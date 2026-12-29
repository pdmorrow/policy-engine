// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

//! How the agent reaches the policy-engine on its own node.
//!
//! Every request to the engine (GraphQL, metrics scrape, WebSockets) is built
//! from a [`LocalEngine`], so that all of them carry the API token.

use anyhow::{Context, Result};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    tungstenite::{
        client::IntoClientRequest,
        http::{header::AUTHORIZATION, HeaderValue},
    },
    MaybeTlsStream, WebSocketStream,
};

/// Environment variable holding the engine's API token. The engine reads the
/// same one, so both services can share an `EnvironmentFile`.
pub const API_TOKEN_ENV: &str = "POLICY_ENGINE_API_TOKEN";

/// Address of the local policy-engine and the token to present to it.
#[derive(Clone)]
pub struct LocalEngine {
    graphql_url: String,
    api_token: Option<String>,
}

// Written by hand to keep the token out of logs.
impl std::fmt::Debug for LocalEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalEngine")
            .field("graphql_url", &self.graphql_url)
            .field("api_token", &self.api_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl LocalEngine {
    /// `api_token` is sent as a bearer token; `None` or an empty string sends
    /// none. Fails if the token can't be put in an HTTP header.
    pub fn new(graphql_url: impl Into<String>, api_token: Option<String>) -> Result<Self> {
        let engine = Self {
            graphql_url: graphql_url.into(),
            api_token: api_token.filter(|t| !t.is_empty()),
        };
        engine.auth_header()?;
        Ok(engine)
    }

    pub fn has_token(&self) -> bool {
        self.api_token.is_some()
    }

    /// The engine's URL without a path, e.g. `http://127.0.0.1:8080`.
    pub fn base_url(&self) -> String {
        let trimmed = self.graphql_url.trim_end_matches('/');
        trimmed
            .strip_suffix("/graphql")
            .unwrap_or(trimmed)
            .trim_end_matches('/')
            .to_string()
    }

    /// A blocking GraphQL client. Build and use it in `spawn_blocking`.
    pub fn graphql_client(&self) -> policy_engine_dev::PolicyClient {
        policy_engine_dev::PolicyClient::with_config(policy_engine_dev::ClientConfig {
            server_url: self.graphql_url.clone(),
            api_token: self.api_token.clone(),
            ..Default::default()
        })
    }

    /// Start a GET request for `path` (e.g. `/metrics`).
    pub fn get(&self, client: &reqwest::Client, path: &str) -> reqwest::RequestBuilder {
        let request = client.get(format!("{}{}", self.base_url(), path));
        match &self.api_token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }

    /// Open the WebSocket at `path` (e.g. `/ws/events`).
    pub async fn connect_ws(
        &self,
        path: &str,
    ) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>> {
        let mut request = self.ws_url(path).into_client_request()?;
        if let Some(value) = self.auth_header()? {
            request.headers_mut().insert(AUTHORIZATION, value);
        }
        let (stream, _) = tokio_tungstenite::connect_async(request).await?;
        Ok(stream)
    }

    fn ws_url(&self, path: &str) -> String {
        let base = self.base_url();
        if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}{path}")
        } else {
            let rest = base.strip_prefix("http://").unwrap_or(&base);
            format!("ws://{rest}{path}")
        }
    }

    fn auth_header(&self) -> Result<Option<HeaderValue>> {
        self.api_token
            .as_ref()
            .map(|token| {
                let mut value = HeaderValue::from_str(&format!("Bearer {token}")).context(
                    "the policy-engine API token has characters that HTTP doesn't allow",
                )?;
                value.set_sensitive(true);
                Ok(value)
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn engine(url: &str) -> LocalEngine {
        LocalEngine::new(url, None).unwrap()
    }

    /// Accept one connection, answer it with `response`, and return the
    /// request's headers through the join handle.
    fn capture_request(response: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/graphql", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(response.as_bytes());
            String::from_utf8_lossy(&request).to_ascii_lowercase()
        });
        (url, handle)
    }

    const UNAUTHORIZED: &str =
        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    #[test]
    fn base_url_strips_graphql_and_slashes() {
        for url in [
            "http://127.0.0.1:8080/graphql",
            "http://127.0.0.1:8080/graphql/",
            "http://127.0.0.1:8080/",
            "http://127.0.0.1:8080",
        ] {
            assert_eq!(engine(url).base_url(), "http://127.0.0.1:8080", "{url}");
        }
    }

    #[test]
    fn ws_url_follows_the_scheme() {
        assert_eq!(
            engine("http://localhost:8080/graphql").ws_url("/ws/events"),
            "ws://localhost:8080/ws/events"
        );
        assert_eq!(
            engine("https://localhost:8080/graphql").ws_url("/ws/alerts"),
            "wss://localhost:8080/ws/alerts"
        );
        assert_eq!(
            engine("localhost:8080").ws_url("/ws/rule-events"),
            "ws://localhost:8080/ws/rule-events"
        );
    }

    #[test]
    fn empty_token_counts_as_none() {
        let engine = LocalEngine::new("http://localhost", Some(String::new())).unwrap();
        assert!(!engine.has_token());
    }

    #[test]
    fn token_that_does_not_fit_in_a_header_is_refused() {
        let err = LocalEngine::new("http://localhost", Some("se\ncret".into())).unwrap_err();
        assert!(!format!("{err:#}").contains("cret"), "{err:#}");
    }

    #[test]
    fn debug_output_hides_the_token() {
        let engine = LocalEngine::new("http://localhost", Some("s3cret".into())).unwrap();
        let debug = format!("{engine:?}");
        assert!(!debug.contains("s3cret"), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
    }

    /// Send one request of each kind and return the headers the engine saw.
    async fn requests_with(token: Option<&str>) -> [String; 3] {
        let new = |url| LocalEngine::new(url, token.map(String::from)).unwrap();

        let (url, graphql) = capture_request(UNAUTHORIZED);
        let engine = new(url);
        tokio::task::spawn_blocking(move || engine.graphql_client().status().unwrap_err())
            .await
            .unwrap();

        let (url, metrics) = capture_request(UNAUTHORIZED);
        let client = reqwest::Client::new();
        new(url).get(&client, "/metrics").send().await.unwrap();

        let (url, ws) = capture_request(UNAUTHORIZED);
        new(url).connect_ws("/ws/events").await.unwrap_err();

        [graphql, metrics, ws].map(|h| h.join().unwrap())
    }

    #[tokio::test]
    async fn every_kind_of_request_carries_the_token() {
        let [graphql, metrics, ws] = requests_with(Some("s3cret")).await;
        assert!(graphql.starts_with("post /graphql "), "{graphql}");
        assert!(metrics.starts_with("get /metrics "), "{metrics}");
        assert!(ws.starts_with("get /ws/events "), "{ws}");
        for request in [graphql, metrics, ws] {
            assert!(
                request.contains("\r\nauthorization: bearer s3cret\r\n"),
                "{request}"
            );
        }
    }

    #[tokio::test]
    async fn no_token_sends_no_authorization_header() {
        for request in requests_with(None).await {
            assert!(!request.contains("authorization:"), "{request}");
        }
    }
}
