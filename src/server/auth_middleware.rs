// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

//! Request authentication middleware for actix-web.
//!
//! The [`AuthProvider`] trait abstracts the authentication decision so that
//! different schemes (Bearer token, JWT, mTLS, API key, …) can be plugged in
//! without changing the middleware itself.
//!
//! Provided implementations:
//! - [`BearerTokenAuth`] — validates a static bearer token in constant time.
//! - [`AllowAll`] — permits every request; used when auth is disabled and in tests.
//!
//! What is protected: every request whose path matches a registered route
//! (`/graphql`, `/metrics`, `/ws/*`, …) except `/health`. Paths that match no
//! route — the web UI's static files and its SPA fallback — are public: they
//! carry no data, and the browser has to load them before it can ask the user
//! for a token. Deciding by route match rather than by a path list keeps any
//! future API route protected by default.
//!
//! Where the token comes from: the `Authorization: Bearer <token>` header, or,
//! on `/ws/*` only, a `?token=<token>` query parameter — browsers cannot set
//! headers on a WebSocket upgrade. The query form is refused elsewhere so the
//! token doesn't end up in URLs it has no need to be in.

use std::sync::Arc;

use actix_web::{
    body::{BoxBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    middleware::Next,
    web, Error, HttpResponse,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

// ---------------------------------------------------------------------------
// AuthProvider trait
// ---------------------------------------------------------------------------

/// Trait for authentication backends.
///
/// The middleware calls [`is_authorized`](AuthProvider::is_authorized) with
/// the bearer credential the request presented (if any). Implementors return
/// `true` to allow the request or `false` to reject it with HTTP 401.
pub trait AuthProvider: Send + Sync {
    /// Return `true` if a request presenting `token` should be allowed.
    ///
    /// `token` is the credential from `Authorization: Bearer <token>` (or the
    /// `?token=` query parameter on WebSocket paths), or `None` if the request
    /// presented none.
    fn is_authorized(&self, token: Option<&str>) -> bool;
}

// ---------------------------------------------------------------------------
// BearerTokenAuth
// ---------------------------------------------------------------------------

/// Validates a static bearer token.
///
/// The comparison is constant-time: both sides are hashed with SHA-256 and the
/// digests compared with [`subtle`], so neither the token's contents nor its
/// length leak through response timing. An empty configured token authorizes
/// nothing (fail closed) rather than matching an empty `Bearer ` header.
pub struct BearerTokenAuth {
    expected_digest: Option<[u8; 32]>,
}

impl BearerTokenAuth {
    pub fn new(token: impl Into<String>) -> Self {
        let token = token.into();
        Self {
            expected_digest: (!token.is_empty()).then(|| Sha256::digest(token.as_bytes()).into()),
        }
    }
}

impl AuthProvider for BearerTokenAuth {
    fn is_authorized(&self, token: Option<&str>) -> bool {
        let (Some(expected), Some(token)) = (self.expected_digest.as_ref(), token) else {
            return false;
        };
        if token.is_empty() {
            return false;
        }
        let presented: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        presented.ct_eq(expected).into()
    }
}

// ---------------------------------------------------------------------------
// AllowAll
// ---------------------------------------------------------------------------

/// Permits every request unconditionally.
///
/// Used when `POLICY_ENGINE_API_TOKEN` is not set and in unit tests that do
/// not need to exercise authentication.
pub struct AllowAll;

impl AuthProvider for AllowAll {
    fn is_authorized(&self, _token: Option<&str>) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Middleware function
// ---------------------------------------------------------------------------

/// The pattern actix records for the web UI's `Files::new("/", root)` mount:
/// a catch-all prefix, normalised to the empty string. Every path matches it,
/// so it must not count as an API route.
const UI_MOUNT_PATTERN: &str = "";

/// Whether `req` needs authenticating: it matches a registered route other
/// than `/health`. Paths that match no route, or only the web UI's catch-all
/// static-file mount, are public.
fn requires_auth(req: &ServiceRequest) -> bool {
    req.path() != "/health" && req.match_pattern().is_some_and(|p| p != UI_MOUNT_PATTERN)
}

/// The bearer credential `req` presents: the `Authorization: Bearer` header,
/// else (WebSocket paths only) the `token` query parameter.
fn presented_token(req: &ServiceRequest) -> Option<String> {
    if let Some(h) = req.headers().get(actix_web::http::header::AUTHORIZATION) {
        // A header that is present but not a Bearer credential is a failed
        // attempt, not a reason to look elsewhere.
        return h
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned);
    }
    if !req.path().starts_with("/ws/") {
        return None;
    }
    web::Query::<std::collections::HashMap<String, String>>::from_query(req.query_string())
        .ok()
        .and_then(|q| q.into_inner().remove("token"))
}

/// actix-web middleware that delegates auth decisions to an [`AuthProvider`].
///
/// The provider is read from `web::Data<Arc<dyn AuthProvider>>` registered on
/// the application. Register this *inside* the CORS layer (i.e. `.wrap()` it
/// before `.wrap(cors)`), so that CORS preflights are answered without a token
/// and 401 responses still carry CORS headers.
pub async fn auth_middleware(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<BoxBody>, Error> {
    if !requires_auth(&req) {
        return next.call(req).await.map(|r| r.map_into_boxed_body());
    }

    let provider = req.app_data::<web::Data<Arc<dyn AuthProvider>>>().cloned();
    let authorized = match provider {
        Some(p) => p.is_authorized(presented_token(&req).as_deref()),
        None => true, // no provider registered → allow (open dev mode)
    };

    if authorized {
        next.call(req).await.map(|r| r.map_into_boxed_body())
    } else {
        let response = HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "unauthorized",
            "message": "Missing or invalid Bearer token"
        }));
        Ok(req.into_response(response).map_into_boxed_body())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use actix_web::middleware::from_fn;
    use actix_web::{test as actix_test, web, App, HttpResponse};

    use super::*;

    async fn ok_handler() -> HttpResponse {
        HttpResponse::Ok().body("ok")
    }

    fn app_with_provider(provider: Arc<dyn AuthProvider>) -> web::Data<Arc<dyn AuthProvider>> {
        web::Data::new(provider)
    }

    // --- AllowAll ---

    #[actix_web::test]
    async fn allow_all_permits_any_request() {
        let app = actix_test::init_service(
            App::new()
                .app_data(app_with_provider(Arc::new(AllowAll)))
                .wrap(from_fn(auth_middleware))
                .route("/graphql", web::post().to(ok_handler)),
        )
        .await;
        let req = actix_test::TestRequest::post().uri("/graphql").to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
    }

    #[actix_web::test]
    async fn no_provider_registered_allows_all() {
        // Simulates dev mode where no Data<Arc<dyn AuthProvider>> is set.
        let app = actix_test::init_service(
            App::new()
                .wrap(from_fn(auth_middleware))
                .route("/graphql", web::post().to(ok_handler)),
        )
        .await;
        let req = actix_test::TestRequest::post().uri("/graphql").to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
    }

    // --- Health bypass ---

    #[actix_web::test]
    async fn health_is_always_public_with_bearer_auth() {
        let app = actix_test::init_service(
            App::new()
                .app_data(app_with_provider(Arc::new(BearerTokenAuth::new("secret"))))
                .wrap(from_fn(auth_middleware))
                .route("/health", web::get().to(ok_handler)),
        )
        .await;
        let req = actix_test::TestRequest::get().uri("/health").to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
    }

    // --- BearerTokenAuth ---

    #[actix_web::test]
    async fn valid_bearer_token_allows_request() {
        let app = actix_test::init_service(
            App::new()
                .app_data(app_with_provider(Arc::new(BearerTokenAuth::new(
                    "secret123",
                ))))
                .wrap(from_fn(auth_middleware))
                .route("/metrics", web::get().to(ok_handler)),
        )
        .await;
        let req = actix_test::TestRequest::get()
            .uri("/metrics")
            .insert_header(("Authorization", "Bearer secret123"))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
    }

    #[actix_web::test]
    async fn missing_token_returns_401() {
        let app = actix_test::init_service(
            App::new()
                .app_data(app_with_provider(Arc::new(BearerTokenAuth::new(
                    "secret123",
                ))))
                .wrap(from_fn(auth_middleware))
                .route("/metrics", web::get().to(ok_handler)),
        )
        .await;
        let req = actix_test::TestRequest::get().uri("/metrics").to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 401);
    }

    #[actix_web::test]
    async fn wrong_token_returns_401() {
        let app = actix_test::init_service(
            App::new()
                .app_data(app_with_provider(Arc::new(BearerTokenAuth::new(
                    "secret123",
                ))))
                .wrap(from_fn(auth_middleware))
                .route("/metrics", web::get().to(ok_handler)),
        )
        .await;
        let req = actix_test::TestRequest::get()
            .uri("/metrics")
            .insert_header(("Authorization", "Bearer wrong"))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), 401);
    }

    // --- What is protected ---

    /// App with a bearer provider, API routes, and a static-file service at
    /// "/" with an SPA fallback — the same shape as the real server.
    macro_rules! app_with_ui {
        ($root:expr) => {{
            let root: &std::path::Path = $root;
            let index = root.join("index.html");
            actix_test::init_service(
                App::new()
                    .app_data(app_with_provider(Arc::new(BearerTokenAuth::new(
                        "secret123",
                    ))))
                    .wrap(from_fn(auth_middleware))
                    .route("/graphql", web::post().to(ok_handler))
                    .route("/graphql", web::get().to(ok_handler))
                    .route("/metrics", web::get().to(ok_handler))
                    .route("/ws/events", web::get().to(ok_handler))
                    .service(
                        actix_files::Files::new("/", root)
                            .index_file("index.html")
                            .default_handler(actix_web::dev::fn_service(
                                move |req: ServiceRequest| {
                                    let index = index.clone();
                                    async move {
                                        let res = actix_files::NamedFile::open_async(index)
                                            .await?
                                            .into_response(req.request());
                                        Ok(req.into_response(res))
                                    }
                                },
                            )),
                    ),
            )
            .await
        }};
    }

    fn ui_root(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pe-auth-ui-{}-{}", name, std::process::id()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), "<html>ui</html>").unwrap();
        std::fs::write(dir.join("assets/app.js"), "console.log(1)").unwrap();
        dir
    }

    #[actix_web::test]
    async fn static_ui_files_are_public() {
        let root = ui_root("static");
        let app = app_with_ui!(&root);
        for path in [
            "/",
            "/index.html",
            "/assets/app.js",
            "/rules/some-spa-route",
        ] {
            let req = actix_test::TestRequest::get().uri(path).to_request();
            let resp = actix_test::call_service(&app, req).await;
            assert_eq!(resp.status(), 200, "{path} should be public");
        }
        std::fs::remove_dir_all(root).ok();
    }

    #[actix_web::test]
    async fn api_routes_still_require_token_alongside_ui() {
        let root = ui_root("api");
        let app = app_with_ui!(&root);
        for (method, path) in [
            ("POST", "/graphql"),
            ("GET", "/graphql"),
            ("GET", "/metrics"),
            ("GET", "/ws/events"),
            ("GET", "/graphql?x=1"),
        ] {
            let req = actix_test::TestRequest::default()
                .method(method.parse().unwrap())
                .uri(path)
                .to_request();
            let resp = actix_test::call_service(&app, req).await;
            assert_eq!(resp.status(), 401, "{method} {path} should need a token");
        }
        std::fs::remove_dir_all(root).ok();
    }

    #[actix_web::test]
    async fn ws_accepts_query_token() {
        let root = ui_root("wsq");
        let app = app_with_ui!(&root);
        let req = actix_test::TestRequest::get()
            .uri("/ws/events?token=secret123")
            .to_request();
        assert_eq!(actix_test::call_service(&app, req).await.status(), 200);
        let req = actix_test::TestRequest::get()
            .uri("/ws/events?token=wrong")
            .to_request();
        assert_eq!(actix_test::call_service(&app, req).await.status(), 401);
        std::fs::remove_dir_all(root).ok();
    }

    #[actix_web::test]
    async fn query_token_refused_outside_ws() {
        let root = ui_root("q");
        let app = app_with_ui!(&root);
        let req = actix_test::TestRequest::get()
            .uri("/metrics?token=secret123")
            .to_request();
        assert_eq!(actix_test::call_service(&app, req).await.status(), 401);
        std::fs::remove_dir_all(root).ok();
    }

    #[actix_web::test]
    async fn non_bearer_header_is_not_overridden_by_query_token() {
        let root = ui_root("basic");
        let app = app_with_ui!(&root);
        let req = actix_test::TestRequest::get()
            .uri("/ws/events?token=secret123")
            .insert_header(("Authorization", "Basic dXNlcjpwYXNz"))
            .to_request();
        assert_eq!(actix_test::call_service(&app, req).await.status(), 401);
        std::fs::remove_dir_all(root).ok();
    }

    #[actix_web::test]
    async fn empty_bearer_rejected_when_configured_token_empty() {
        let app = actix_test::init_service(
            App::new()
                .app_data(app_with_provider(Arc::new(BearerTokenAuth::new(""))))
                .wrap(from_fn(auth_middleware))
                .route("/metrics", web::get().to(ok_handler)),
        )
        .await;
        let req = actix_test::TestRequest::get()
            .uri("/metrics")
            .insert_header(("Authorization", "Bearer "))
            .to_request();
        assert_eq!(actix_test::call_service(&app, req).await.status(), 401);
    }

    // --- BearerTokenAuth unit tests (no HTTP layer) ---

    #[test]
    fn bearer_auth_accepts_correct_token() {
        let auth = BearerTokenAuth::new("mytoken");
        assert!(auth.is_authorized(Some("mytoken")));
    }

    #[test]
    fn bearer_auth_rejects_wrong_token() {
        let auth = BearerTokenAuth::new("mytoken");
        assert!(!auth.is_authorized(Some("wrong")));
        assert!(!auth.is_authorized(Some("mytoken2")));
        assert!(!auth.is_authorized(Some("mytoke")));
    }

    #[test]
    fn bearer_auth_with_empty_configured_token_fails_closed() {
        let auth = BearerTokenAuth::new("");
        assert!(!auth.is_authorized(Some("")));
        assert!(!auth.is_authorized(Some("anything")));
        assert!(!auth.is_authorized(None));
    }

    #[test]
    fn bearer_auth_rejects_empty_presented_token() {
        let auth = BearerTokenAuth::new("mytoken");
        assert!(!auth.is_authorized(Some("")));
    }

    #[test]
    fn bearer_auth_rejects_missing_header() {
        let auth = BearerTokenAuth::new("mytoken");
        assert!(!auth.is_authorized(None));
    }

    #[test]
    fn bearer_auth_does_not_strip_scheme_itself() {
        // The middleware strips "Bearer "; the provider sees only the token.
        let auth = BearerTokenAuth::new("mytoken");
        assert!(!auth.is_authorized(Some("Bearer mytoken")));
    }
}
