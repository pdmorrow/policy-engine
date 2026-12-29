// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

use futures_util::StreamExt;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::local_engine::LocalEngine;
use policy_controller_proto::controller::{
    agent_message::Payload as AgentPayload, AgentMessage, RuleLifecycleBatch,
};

/// Delay before reconnecting after a WebSocket error.
const RECONNECT_DELAY: Duration = Duration::from_secs(5);

/// Connects to the local policy-engine `/ws/rule-events` WebSocket and forwards
/// rule lifecycle events to the controller via the agent gRPC stream.
///
/// Reconnects automatically on disconnect or error.
/// Exits when `tx` is closed.
pub async fn run(engine: LocalEngine, node_id: String, tx: mpsc::Sender<AgentMessage>) {
    loop {
        if tx.is_closed() {
            break;
        }
        match run_once(&engine, &node_id, &tx).await {
            Ok(()) => log::debug!("RuleLifecycleForwarder: WebSocket closed cleanly, reconnecting"),
            Err(e) => log::warn!(
                "RuleLifecycleForwarder: WebSocket error: {:#}, reconnecting",
                e
            ),
        }
        tokio::select! {
            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
            _ = tx.closed() => break,
        }
    }
}

async fn run_once(
    engine: &LocalEngine,
    node_id: &str,
    tx: &mpsc::Sender<AgentMessage>,
) -> anyhow::Result<()> {
    let ws_stream = engine.connect_ws("/ws/rule-events").await?;
    let (_, mut read) = ws_stream.split();

    while let Some(msg) = read.next().await {
        match msg {
            Err(e) => return Err(e.into()),
            Ok(Message::Text(text)) => {
                forward_event(text.as_bytes().to_vec(), node_id, tx).await?;
            }
            Ok(Message::Binary(bytes)) => {
                forward_event(bytes.to_vec(), node_id, tx).await?;
            }
            Ok(_) => {} // Ping / Pong / Close frames — ignore
        }
    }
    Ok(())
}

async fn forward_event(
    event_json: Vec<u8>,
    node_id: &str,
    tx: &mpsc::Sender<AgentMessage>,
) -> anyhow::Result<()> {
    let msg = AgentMessage {
        payload: Some(AgentPayload::RuleLifecycleEvents(RuleLifecycleBatch {
            node_id: node_id.to_string(),
            events_json: vec![event_json],
        })),
    };
    tx.send(msg)
        .await
        .map_err(|_| anyhow::anyhow!("RuleLifecycleForwarder: stream channel closed"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_run_exits_when_tx_closed() {
        let (tx, rx) = mpsc::channel::<AgentMessage>(8);
        drop(rx);
        tokio::time::timeout(
            Duration::from_secs(1),
            run(
                LocalEngine::new("http://127.0.0.1:0", None).unwrap(),
                "node-1".to_string(),
                tx,
            ),
        )
        .await
        .unwrap();
    }
}
