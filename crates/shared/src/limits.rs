//! Protocol constants and hard limits enforced on all untrusted peer input.

/// QUIC ALPN for the single shared connection per peer pair (ADR-1).
pub const ALPN: &[u8] = b"/rustp2p/1";

/// Wire protocol major version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum size in bytes of a single Control stream frame payload (64 KiB).
pub const MAX_CONTROL_FRAME: usize = 64 * 1024;

/// Maximum size in bytes of a File stream header/control frame payload (4 KiB).
pub const MAX_FILE_HEADER_FRAME: usize = 4 * 1024;

/// Maximum UTF-8 byte length of a chat message body (16 KiB).
pub const MAX_CHAT_BODY_BYTES: usize = 16 * 1024;

/// Maximum UTF-8 byte length of a peer display name.
pub const MAX_DISPLAY_NAME_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a file name on the wire.
pub const MAX_FILENAME_BYTES: usize = 255;

/// Block unit for file hashing and resume tracking (1 MiB).
pub const FILE_BLOCK_SIZE: u32 = 1024 * 1024;

/// Streaming I/O read/write chunk size (64 KiB).
pub const FILE_WRITE_CHUNK: usize = 64 * 1024;

/// Maximum allowed forward clock drift for remote HLC timestamps (5 minutes).
pub const MAX_HLC_DRIFT_MS: u64 = 5 * 60 * 1000;

/// Maximum number of `(start, end)` block ranges allowed in `FileDecision::Accept`.
pub const MAX_HAVE_BLOCKS_RANGES: usize = 16_384;

/// Default maximum concurrent file transfers per peer.
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 3;

/// Default auto-accept file size threshold when auto-accept is enabled for a `Verified` peer.
/// `0` means unlimited (per DECISIONS.md §2; free disk space is still checked).
pub const DEFAULT_AUTO_ACCEPT_MAX_BYTES: u64 = 0;

/// Default maximum accepted file size (50 GiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 50 * 1024 * 1024 * 1024;

/// Maximum UTF-8 byte length of a serialized pairing ticket string.
pub const MAX_TICKET_BYTES: usize = 2048;

/// Handshake timeout in seconds for Control stream establishment.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 10;

/// QUIC keep-alive interval in seconds.
pub const QUIC_KEEP_ALIVE_SECS: u64 = 15;

/// QUIC idle timeout in seconds.
pub const QUIC_IDLE_TIMEOUT_SECS: u64 = 45;

/// First byte written on every bidirectional QUIC stream to identify its role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    /// Long-lived control stream carrying Hello, Chat, Ack, FileOffer, FileDecision, etc.
    Control = 0x01,
    /// Per-transfer file data stream opened by the file sender.
    File = 0x02,
}

impl TryFrom<u8> for StreamKind {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Control),
            0x02 => Ok(Self::File),
            other => Err(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_kind_round_trip() {
        assert_eq!(StreamKind::try_from(0x01), Ok(StreamKind::Control));
        assert_eq!(StreamKind::try_from(0x02), Ok(StreamKind::File));
        assert_eq!(StreamKind::try_from(0x00), Err(0x00));
        assert_eq!(StreamKind::try_from(0xFF), Err(0xFF));
    }
}
