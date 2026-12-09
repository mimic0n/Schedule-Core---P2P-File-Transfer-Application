//! QUIC stream priority policy (SPEC §6.4, ADR-1).
//!
//! `iroh = "=1.6.0"` (via `noq = "=1.6.0"`) exposes `SendStream::set_priority(i32)`
//! directly, where higher values are transmitted before lower values (default is `0`).
//! Control streams therefore receive strictly higher priority than File streams.

use iroh::endpoint::SendStream;
use shared::limits::StreamKind;

/// Priority assigned to the long-lived Control stream (Hello, Chat, Ack, FileOffer, etc.).
pub const CONTROL_STREAM_PRIORITY: i32 = 100;

/// Priority assigned to bulk File transfer streams.
pub const FILE_STREAM_PRIORITY: i32 = 0;

/// Returns the QUIC send-stream priority for a given [`StreamKind`].
#[must_use]
pub const fn priority_for_kind(kind: StreamKind) -> i32 {
    match kind {
        StreamKind::Control => CONTROL_STREAM_PRIORITY,
        StreamKind::File => FILE_STREAM_PRIORITY,
    }
}

/// Applies the configured QUIC stream priority to `send_stream`.
///
/// Logs a debug message if the stream was already closed before priority could be set.
pub fn apply_stream_priority(send_stream: &SendStream, kind: StreamKind) {
    let prio = priority_for_kind(kind);
    if let Err(err) = send_stream.set_priority(prio) {
        tracing::debug!(?kind, priority = prio, error = %err, "failed to set stream priority on closed stream");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_priority_exceeds_file_priority() {
        assert!(
            priority_for_kind(StreamKind::Control) > priority_for_kind(StreamKind::File),
            "Control stream must have strictly higher QUIC priority than File streams"
        );
    }
}
