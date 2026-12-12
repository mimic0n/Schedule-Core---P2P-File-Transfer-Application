#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Standalone CLI binary for the RustP2P Untrusted E2EE Mailbox Server.
//!
//! Environment variables:
//! - `MAILBOX_BIND` (default: `127.0.0.1:8787`)
//! - `MAILBOX_DB`   (default: `mailbox.db`)

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use mailbox_server::{MailboxStore, spawn_mailbox_server};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let bind_raw = std::env::var("MAILBOX_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_owned());
    let bind_addr: SocketAddr = match bind_raw.parse() {
        Ok(addr) => addr,
        Err(err) => {
            tracing::error!(bind = %bind_raw, error = %err, "invalid MAILBOX_BIND address");
            std::process::exit(1);
        }
    };

    let db_path =
        PathBuf::from(std::env::var("MAILBOX_DB").unwrap_or_else(|_| "mailbox.db".to_owned()));

    let store = match MailboxStore::open(&db_path) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            tracing::error!(path = %db_path.display(), error = %err, "failed to open mailbox DB");
            std::process::exit(1);
        }
    };

    let server = match spawn_mailbox_server(bind_addr, store).await {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to start mailbox server");
            std::process::exit(1);
        }
    };

    tracing::info!(
        url = %server.base_url(),
        db = %db_path.display(),
        "RustP2P Untrusted E2EE Mailbox Server listening (press Ctrl+C to stop)"
    );

    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %err, "ctrl_c listener error");
    }
    server.shutdown();
}
