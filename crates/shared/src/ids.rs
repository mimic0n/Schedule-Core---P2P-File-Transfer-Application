//! Core identifier types (`PeerId`, `MsgId`, `TransferId`) and formatting helpers.

/// 32-byte Ed25519 public key identifying a peer (`iroh::EndpointId`).
pub type PeerId = [u8; 32];

/// 32-byte root Ed25519 public key identifying a user account across multiple devices (SPEC §19.3).
pub type AccountId = [u8; 32];

/// 32-byte Ed25519 public key identifying a specific device (`iroh::EndpointId`, SPEC §19.3).
pub type DeviceId = PeerId;

/// 16-byte time-ordered message identifier (UUIDv7).
pub type MsgId = [u8; 16];

/// 16-byte time-ordered file transfer identifier (UUIDv7).
pub type TransferId = [u8; 16];

/// 16-byte time-ordered batch identifier grouping multi-recipient or folder transfers (UUIDv7).
pub type BatchId = [u8; 16];

/// 16-byte time-ordered group conversation identifier (UUIDv7, SPEC §19.3).
pub type GroupId = [u8; 16];

/// 16-byte time-ordered multi-device sync event identifier (UUIDv7, SPEC §19.3).
pub type EventId = [u8; 16];

/// 16-byte time-ordered mailbox envelope identifier (UUIDv7, SPEC §19.3).
pub type EnvelopeId = [u8; 16];

/// 16-byte random one-time pairing ticket identifier.
pub type TicketId = [u8; 16];

/// Generates a new UUIDv7 `MsgId` on native targets.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn new_msg_id() -> MsgId {
    uuid::Uuid::now_v7().into_bytes()
}

/// Generates a new UUIDv7 `TransferId` on native targets.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn new_transfer_id() -> TransferId {
    uuid::Uuid::now_v7().into_bytes()
}

/// Generates a new UUIDv7 `BatchId` on native targets.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn new_batch_id() -> BatchId {
    uuid::Uuid::now_v7().into_bytes()
}

/// Generates a new UUIDv7 `GroupId` on native targets.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn new_group_id() -> GroupId {
    uuid::Uuid::now_v7().into_bytes()
}

/// Generates a new UUIDv7 `EventId` on native targets.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn new_event_id() -> EventId {
    uuid::Uuid::now_v7().into_bytes()
}

/// Generates a new UUIDv7 `EnvelopeId` on native targets.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn new_envelope_id() -> EnvelopeId {
    uuid::Uuid::now_v7().into_bytes()
}

/// Deterministically builds a UUIDv7-formatted 16-byte ID from a 48-bit Unix
/// millisecond timestamp and 10 random bytes. Works on all targets including WASM.
#[must_use]
pub fn uuidv7_from_parts(unix_ms: u64, rand_bytes: [u8; 10]) -> [u8; 16] {
    let ts_bytes = unix_ms.to_be_bytes();
    let mut out = [0u8; 16];
    // 48-bit big-endian Unix timestamp in ms (bytes 0..6)
    out[0..6].copy_from_slice(&ts_bytes[2..8]);
    // 10 random bytes in bytes 6..16
    out[6..16].copy_from_slice(&rand_bytes);
    // Set version = 7 (0b0111) in high nibble of byte 6
    out[6] = (out[6] & 0x0F) | 0x70;
    // Set RFC 4122 variant (0b10xx) in top 2 bits of byte 8
    out[8] = (out[8] & 0x3F) | 0x80;
    out
}

/// Encodes a byte slice as lowercase hexadecimal.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Formats a short, log-safe representation of a `PeerId` (first 8 hex characters).
#[must_use]
pub fn short_peer_id(peer_id: &PeerId) -> String {
    to_hex(&peer_id[..4])
}

/// Decodes a lowercase or uppercase hexadecimal string into a fixed-size byte array.
pub fn from_hex<const N: usize>(s: &str) -> Result<[u8; N], HexDecodeError> {
    if s.len() != N * 2 {
        return Err(HexDecodeError::InvalidLength {
            expected: N * 2,
            actual: s.len(),
        });
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for i in 0..N {
        let hi = decode_nibble(bytes[i * 2])?;
        let lo = decode_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Result<u8, HexDecodeError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(HexDecodeError::InvalidChar(other as char)),
    }
}

/// Error returned when decoding a hexadecimal identifier fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HexDecodeError {
    #[error("invalid hex length: expected {expected} chars, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("invalid hex character: {0:?}")]
    InvalidChar(char),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuidv7_from_parts_sets_version_and_variant_and_orders_by_time() {
        let a = uuidv7_from_parts(1_700_000_000_000, [0xAA; 10]);
        let b = uuidv7_from_parts(1_700_000_000_001, [0x00; 10]);

        assert_eq!(a[6] >> 4, 7);
        assert_eq!(a[8] >> 6, 0b10);
        assert!(a < b);
    }

    #[test]
    fn hex_round_trip_and_errors() {
        let id: MsgId = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let hex = to_hex(&id);
        assert_eq!(hex, "0123456789abcdeffedcba9876543210");
        assert_eq!(from_hex::<16>(&hex), Ok(id));
        assert_eq!(from_hex::<16>(&hex.to_uppercase()), Ok(id));

        assert!(matches!(
            from_hex::<16>("0123"),
            Err(HexDecodeError::InvalidLength {
                expected: 32,
                actual: 4
            })
        ));
        assert!(matches!(
            from_hex::<4>("0123456z"),
            Err(HexDecodeError::InvalidChar('z'))
        ));
    }

    #[test]
    fn short_peer_id_returns_8_hex_chars() {
        let mut peer = [0u8; 32];
        peer[0] = 0xde;
        peer[1] = 0xad;
        peer[2] = 0xbe;
        peer[3] = 0xef;
        assert_eq!(short_peer_id(&peer), "deadbeef");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_uuidv7_generators_are_distinct() {
        let m1 = new_msg_id();
        let m2 = new_msg_id();
        assert_ne!(m1, m2);

        let t1 = new_transfer_id();
        let t2 = new_transfer_id();
        assert_ne!(t1, t2);
    }
}
