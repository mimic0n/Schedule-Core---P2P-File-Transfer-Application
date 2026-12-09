//! In-process test helpers for spinning up isolated loopback nodes and fault-injection
//! streams (SPEC §5, §14).

pub mod faulty_stream;

use std::time::Duration;

use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::identity::{InMemorySecretStore, LocalIdentity};
use crate::net::endpoint::EndpointConfig;
use crate::store::Store;
use crate::{Node, NodeConfig, NodeEvent};

/// A self-contained in-process test node backed by an in-memory SQLCipher DB and
/// an isolated loopback iroh endpoint (no relays, no Internet, no LAN mDNS).
pub struct TestNode {
    pub node: Node,
    pub events: mpsc::Receiver<NodeEvent>,
}

impl TestNode {
    /// Spawns a fresh isolated [`TestNode`] with the given `display_name`.
    pub async fn spawn(display_name: &str) -> Result<Self, crate::error::CoreError> {
        let secret_store = InMemorySecretStore::new();
        let identity = LocalIdentity::load_or_create(&secret_store)?;
        let db_key = Zeroizing::new([0x5A; 32]);
        let store = Store::open_in_memory(&db_key).await?;
        let config = NodeConfig {
            display_name: display_name.to_owned(),
            endpoint: EndpointConfig::local_test(),
        };
        let (node, events) = Node::start(identity, store, config).await?;
        Ok(Self { node, events })
    }

    /// Waits for the next [`NodeEvent`] matching `predicate` within `timeout`.
    pub async fn wait_event<F, T>(&mut self, timeout: Duration, mut predicate: F) -> Option<T>
    where
        F: FnMut(NodeEvent) -> Option<T>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match tokio::time::timeout(remaining, self.events.recv()).await {
                Ok(Some(ev)) => {
                    if let Some(found) = predicate(ev) {
                        return Some(found);
                    }
                }
                Ok(None) | Err(_) => return None,
            }
        }
    }
}
