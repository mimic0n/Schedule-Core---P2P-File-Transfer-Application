//! Wire protocol types, validation, bounded postcard framing, and block-range algebra
//! (SPEC §7.2–§7.5, §8.6).

use serde::{Deserialize, Serialize};

use crate::hlc::Hlc;
use crate::ids::{
    AccountId, BatchId, DeviceId, EnvelopeId, EventId, GroupId, MsgId, PeerId, TicketId, TransferId,
};
use crate::limits::{
    FILE_BLOCK_SIZE, MAX_CHAT_BODY_BYTES, MAX_CONTROL_FRAME, MAX_DISPLAY_NAME_BYTES,
    MAX_ENVELOPE_BYTES, MAX_FILE_HEADER_FRAME, MAX_FILENAME_BYTES, MAX_FOLDER_FILES,
    MAX_GROUP_MEMBERS, MAX_GROUP_NAME_BYTES, MAX_HAVE_BLOCKS_RANGES, MAX_RELATIVE_PATH_BYTES,
    PROTOCOL_VERSION,
};

/// Wire codec and validation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("frame too short: expected at least 4 length-prefix bytes, got {0}")]
    TruncatedHeader(usize),
    #[error("frame payload length {len} exceeds maximum allowed {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("incomplete frame payload: declared {declared} bytes, got {actual}")]
    IncompleteFrame { declared: usize, actual: usize },
    #[error("postcard serialization/deserialization failed: {0}")]
    Postcard(String),
    #[error("unsupported protocol version: {0} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion(u16),
    #[error("display name exceeds {MAX_DISPLAY_NAME_BYTES} bytes (got {0})")]
    DisplayNameTooLong(usize),
    #[error("chat body exceeds {MAX_CHAT_BODY_BYTES} bytes (got {0})")]
    ChatBodyTooLong(usize),
    #[error("file name is empty or exceeds {MAX_FILENAME_BYTES} bytes (got {0})")]
    InvalidFileNameLength(usize),
    #[error("relative path is empty or exceeds {MAX_RELATIVE_PATH_BYTES} bytes (got {0})")]
    InvalidRelativePathLength(usize),
    #[error("folder transfer file count {0} exceeds maximum allowed {MAX_FOLDER_FILES}")]
    TooManyFolderFiles(u32),
    #[error("group name is empty or exceeds {MAX_GROUP_NAME_BYTES} bytes (got {0})")]
    InvalidGroupNameLength(usize),
    #[error("group member count {0} exceeds maximum allowed {MAX_GROUP_MEMBERS}")]
    TooManyGroupMembers(usize),
    #[error("encrypted envelope payload {0} exceeds maximum allowed {MAX_ENVELOPE_BYTES}")]
    EnvelopeTooLarge(usize),
    #[error("invalid cryptographic signature length: expected 64, got {0}")]
    InvalidSignatureLength(usize),
    #[error("invalid block size: {0} (expected {FILE_BLOCK_SIZE})")]
    InvalidBlockSize(u32),
    #[error("too many block ranges: {0} (max {MAX_HAVE_BLOCKS_RANGES})")]
    TooManyBlockRanges(usize),
    #[error("invalid block range [{start}, {end})")]
    InvalidBlockRange { start: u32, end: u32 },
    #[error("block payload length {len} exceeds block size {max}")]
    BlockPayloadTooLarge { len: u32, max: u32 },
}

/// Application-level QUIC connection close codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum CloseCode {
    Normal = 0,
    Duplicate = 1,
    UnknownPeer = 2,
    ProtocolViolation = 3,
    UnsupportedVersion = 4,
}

impl CloseCode {
    /// Converts a QUIC application close code integer into a known `CloseCode`.
    #[must_use]
    pub const fn from_u64(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Normal),
            1 => Some(Self::Duplicate),
            2 => Some(Self::UnknownPeer),
            3 => Some(Self::ProtocolViolation),
            4 => Some(Self::UnsupportedVersion),
            _ => None,
        }
    }

    /// Returns a static, non-sensitive ASCII reason phrase for QUIC `CONNECTION_CLOSE`.
    #[must_use]
    pub const fn reason_bytes(self) -> &'static [u8] {
        match self {
            Self::Normal => b"normal",
            Self::Duplicate => b"duplicate",
            Self::UnknownPeer => b"unknown_peer",
            Self::ProtocolViolation => b"protocol_violation",
            Self::UnsupportedVersion => b"unsupported_version",
        }
    }
}

/// Top-level messages sent over the Control stream (`StreamKind::Control`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMsg {
    Hello(Hello),
    PairRequest {
        ticket_id: TicketId,
    },
    PairResponse {
        accepted: bool,
    },
    Chat(ChatMsg),
    Ack(Ack),
    FileOffer(FileOffer),
    FileDecision(FileDecision),
    FileCancel {
        transfer_id: TransferId,
        reason: CancelReason,
    },
    Bye {
        reason: ByeReason,
    },
    FolderOffer(FolderOffer),
    BatchFileOffer(BatchFileOffer),
    DeviceCert(DeviceCertificate),
    DeviceRevoke(DeviceRevocation),
    E2ee(E2eeEnvelope),
    GroupInvite(GroupInvite),
    GroupMsg(GroupEnvelope),
}

/// Handshake message exchanged immediately on opening the Control stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: u16,
    pub display_name: String,
    pub capabilities: u32,
}

/// 1-to-1 text chat message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMsg {
    pub msg_id: MsgId,
    pub seq: u64,
    pub hlc: Hlc,
    pub body: String,
    pub reply_to: Option<MsgId>,
}

/// Delivery or read acknowledgement for a chat message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub msg_id: MsgId,
    pub kind: AckKind,
}

/// Kind of chat message acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AckKind {
    Delivered,
    Read,
}

/// File transfer offer sent over the Control stream before opening a File stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOffer {
    pub transfer_id: TransferId,
    pub file_name: String,
    pub size: u64,
    pub block_size: u32,
    pub sha256: [u8; 32],
    pub mtime_unix: Option<u64>,
}

/// Summary offer announcing an incoming folder transfer batch (SPEC §19.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderOffer {
    pub batch_id: BatchId,
    pub root_name: String,
    pub total_files: u32,
    pub total_bytes: u64,
    pub manifest_sha256: [u8; 32],
}

/// File transfer offer belonging to a multi-recipient or folder batch (SPEC §19.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchFileOffer {
    pub offer: FileOffer,
    pub batch_id: BatchId,
    /// POSIX-normalized relative path inside the folder (e.g. `docs/sub/report.pdf`), if part of a folder transfer.
    pub relative_path: Option<String>,
}

/// Signed binding between a root user `AccountId` and a specific `DeviceId` + X25519 key (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub device_x25519_pub: [u8; 32],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// 64-byte Ed25519 signature by `account_id`.
    pub signature: Vec<u8>,
}

/// Signed revocation record invalidating a compromised or lost device (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocation {
    pub account_id: AccountId,
    pub revoked_device_id: DeviceId,
    pub revoked_at_ms: u64,
    /// 64-byte Ed25519 signature by `account_id`.
    pub signature: Vec<u8>,
}

/// Application-layer Double Ratchet encrypted envelope (opaque to any relay/mailbox, SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct E2eeEnvelope {
    pub envelope_id: EnvelopeId,
    pub sender_device_id: DeviceId,
    pub recipient_device_id: DeviceId,
    pub dh_pub: [u8; 32],
    pub prev_chain_len: u32,
    pub msg_num: u32,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Group conversation invitation announcing membership (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInvite {
    pub group_id: GroupId,
    pub name: String,
    pub creator_device_id: DeviceId,
    pub member_device_ids: Vec<DeviceId>,
    pub created_at_ms: u64,
}

/// Sender-Key E2EE encrypted group message (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEnvelope {
    pub group_id: GroupId,
    pub msg_id: MsgId,
    pub sender_device_id: DeviceId,
    pub key_id: u32,
    pub chain_index: u32,
    pub hlc: Hlc,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    /// 64-byte Ed25519 signature by `sender_device_id` authenticating the envelope.
    pub signature: Vec<u8>,
}

/// Inner plaintext payloads carried strictly inside a Double Ratchet [`E2eeEnvelope`] (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InnerE2eeMsg {
    /// Distributes a sender's symmetric group chain key to a member device.
    SenderKeyDist {
        group_id: GroupId,
        sender_device_id: DeviceId,
        key_id: u32,
        chain_key: [u8; 32],
        chain_index: u32,
    },
    /// Idempotent multi-device synchronization event (Self-Group).
    SyncEvent(SyncEvent),
    /// Application-layer E2EE direct chat message (for untrusted mailbox delivery).
    DirectChat(ChatMsg),
    /// Encrypted group invite (hidden from untrusted mailbox).
    GroupInvite(GroupInvite),
    /// Encrypted group message wrapped for untrusted mailbox storage.
    GroupMsg(GroupEnvelope),
}

/// Idempotent multi-device synchronization event (SPEC §19.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEvent {
    pub event_id: EventId,
    pub origin_device_id: DeviceId,
    pub hlc: Hlc,
    pub payload: SyncEventPayload,
}

/// State mutation replicated across linked devices of the same account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncEventPayload {
    DirectMessage {
        peer_id: PeerId,
        msg_id: MsgId,
        from_me: bool,
        seq: u64,
        hlc: Hlc,
        body: String,
        reply_to: Option<MsgId>,
        created_at_ms: u64,
    },
    ReadReceipt {
        peer_id: PeerId,
        up_to_msg_id: MsgId,
    },
    ContactUpsert {
        peer_id: PeerId,
        display_name: String,
        verified: bool,
        auto_accept_files: bool,
    },
    ContactRemoved {
        peer_id: PeerId,
    },
}

/// Receiver's decision in response to a `FileOffer` or resume request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileDecision {
    Accept {
        transfer_id: TransferId,
        /// Verified block intervals `[start, end)` already persisted on disk.
        have_blocks: Vec<(u32, u32)>,
    },
    Reject {
        transfer_id: TransferId,
        reason: RejectReason,
    },
}

/// Reason a receiver rejected a `FileOffer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    User,
    NoSpace,
    TooLarge,
    Busy,
}

/// Reason a transfer was cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancelReason {
    User,
    SourceModified,
    DiskError,
    ProtocolError,
}

/// Reason for gracefully closing a peer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ByeReason {
    Shutdown,
    Removed,
    Duplicate,
}

/// Header sent at the beginning of a File stream (`StreamKind::File`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStreamHeader {
    pub transfer_id: TransferId,
    pub start_block: u32,
}

/// Frame marker sent before each raw block payload on a File stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileDataFrame {
    Block(BlockHeader),
    EndMarker,
}

/// Metadata preceding raw block bytes on a File stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub index: u32,
    pub len: u32,
    pub sha256: [u8; 32],
}

/// Final verification response sent by the receiver on the File stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResult {
    pub ok: bool,
    pub reason: Option<FailReason>,
}

/// Reason a file transfer failed verification or I/O on the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailReason {
    BlockHashMismatch,
    FileHashMismatch,
    UnexpectedEof,
    IoError,
    InvalidBlockIndex,
    Cancelled,
}

impl ControlMsg {
    /// Validates all untrusted fields against protocol limits (`limits.rs`).
    pub fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::Hello(h) => {
                if h.version != PROTOCOL_VERSION {
                    return Err(WireError::UnsupportedVersion(h.version));
                }
                if h.display_name.len() > MAX_DISPLAY_NAME_BYTES {
                    return Err(WireError::DisplayNameTooLong(h.display_name.len()));
                }
            }
            Self::Chat(c) => {
                if c.body.len() > MAX_CHAT_BODY_BYTES {
                    return Err(WireError::ChatBodyTooLong(c.body.len()));
                }
            }
            Self::Ack(_)
            | Self::PairRequest { .. }
            | Self::PairResponse { .. }
            | Self::FileCancel { .. }
            | Self::Bye { .. } => {}
            Self::FileOffer(o) => {
                validate_file_offer(o)?;
            }
            Self::FolderOffer(f) => {
                if f.root_name.is_empty() || f.root_name.len() > MAX_FILENAME_BYTES {
                    return Err(WireError::InvalidFileNameLength(f.root_name.len()));
                }
                if (f.total_files as usize) > MAX_FOLDER_FILES {
                    return Err(WireError::TooManyFolderFiles(f.total_files));
                }
            }
            Self::BatchFileOffer(b) => {
                validate_file_offer(&b.offer)?;
                if let Some(rel) = &b.relative_path
                    && (rel.is_empty() || rel.len() > MAX_RELATIVE_PATH_BYTES)
                {
                    return Err(WireError::InvalidRelativePathLength(rel.len()));
                }
            }
            Self::FileDecision(FileDecision::Accept { have_blocks, .. }) => {
                if have_blocks.len() > MAX_HAVE_BLOCKS_RANGES {
                    return Err(WireError::TooManyBlockRanges(have_blocks.len()));
                }
                for &(start, end) in have_blocks {
                    if start >= end {
                        return Err(WireError::InvalidBlockRange { start, end });
                    }
                }
            }
            Self::FileDecision(FileDecision::Reject { .. }) => {}
            Self::DeviceCert(cert) => {
                if cert.signature.len() != 64 {
                    return Err(WireError::InvalidSignatureLength(cert.signature.len()));
                }
            }
            Self::DeviceRevoke(rev) => {
                if rev.signature.len() != 64 {
                    return Err(WireError::InvalidSignatureLength(rev.signature.len()));
                }
            }
            Self::E2ee(env) => {
                if env.ciphertext.is_empty() || env.ciphertext.len() > MAX_ENVELOPE_BYTES {
                    return Err(WireError::EnvelopeTooLarge(env.ciphertext.len()));
                }
            }
            Self::GroupInvite(inv) => {
                if inv.name.is_empty() || inv.name.len() > MAX_GROUP_NAME_BYTES {
                    return Err(WireError::InvalidGroupNameLength(inv.name.len()));
                }
                if inv.member_device_ids.len() > MAX_GROUP_MEMBERS {
                    return Err(WireError::TooManyGroupMembers(inv.member_device_ids.len()));
                }
            }
            Self::GroupMsg(gm) => {
                if gm.ciphertext.is_empty() || gm.ciphertext.len() > MAX_ENVELOPE_BYTES {
                    return Err(WireError::EnvelopeTooLarge(gm.ciphertext.len()));
                }
                if gm.signature.len() != 64 {
                    return Err(WireError::InvalidSignatureLength(gm.signature.len()));
                }
            }
        }
        Ok(())
    }
}

fn validate_file_offer(o: &FileOffer) -> Result<(), WireError> {
    if o.file_name.is_empty() || o.file_name.len() > MAX_FILENAME_BYTES {
        return Err(WireError::InvalidFileNameLength(o.file_name.len()));
    }
    if o.block_size != FILE_BLOCK_SIZE {
        return Err(WireError::InvalidBlockSize(o.block_size));
    }
    Ok(())
}

impl BlockHeader {
    /// Validates that the declared block byte length does not exceed `block_size`.
    pub fn validate(&self, block_size: u32) -> Result<(), WireError> {
        if self.len == 0 || self.len > block_size {
            return Err(WireError::BlockPayloadTooLarge {
                len: self.len,
                max: block_size,
            });
        }
        Ok(())
    }
}

/// Serializes and validates a `ControlMsg` into a length-prefixed frame:
/// `[u32 big-endian length N][N postcard bytes]`.
pub fn encode_control_frame(msg: &ControlMsg) -> Result<Vec<u8>, WireError> {
    msg.validate()?;
    encode_length_prefixed(msg, MAX_CONTROL_FRAME)
}

/// Decodes and validates a complete length-prefixed Control frame.
pub fn decode_control_frame(frame: &[u8]) -> Result<ControlMsg, WireError> {
    let payload = extract_length_prefixed(frame, MAX_CONTROL_FRAME)?;
    decode_control_payload(payload)
}

/// Decodes and validates a Control payload slice (when the caller already read
/// the 4-byte length prefix from the stream).
pub fn decode_control_payload(payload: &[u8]) -> Result<ControlMsg, WireError> {
    if payload.len() > MAX_CONTROL_FRAME {
        return Err(WireError::FrameTooLarge {
            len: payload.len(),
            max: MAX_CONTROL_FRAME,
        });
    }
    let msg: ControlMsg =
        postcard::from_bytes(payload).map_err(|e| WireError::Postcard(e.to_string()))?;
    msg.validate()?;
    Ok(msg)
}

/// Serializes any small File-stream header/result into a length-prefixed frame
/// bounded by `MAX_FILE_HEADER_FRAME`.
pub fn encode_file_header_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, WireError> {
    encode_length_prefixed(value, MAX_FILE_HEADER_FRAME)
}

/// Decodes any small File-stream header/result from a length-prefixed frame
/// bounded by `MAX_FILE_HEADER_FRAME`.
pub fn decode_file_header_frame<T: for<'de> Deserialize<'de>>(
    frame: &[u8],
) -> Result<T, WireError> {
    let payload = extract_length_prefixed(frame, MAX_FILE_HEADER_FRAME)?;
    postcard::from_bytes(payload).map_err(|e| WireError::Postcard(e.to_string()))
}

fn encode_length_prefixed<T: Serialize>(value: &T, max_len: usize) -> Result<Vec<u8>, WireError> {
    let payload = postcard::to_allocvec(value).map_err(|e| WireError::Postcard(e.to_string()))?;
    if payload.len() > max_len {
        return Err(WireError::FrameTooLarge {
            len: payload.len(),
            max: max_len,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| WireError::FrameTooLarge {
        len: payload.len(),
        max: max_len,
    })?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn extract_length_prefixed(frame: &[u8], max_len: usize) -> Result<&[u8], WireError> {
    if frame.len() < 4 {
        return Err(WireError::TruncatedHeader(frame.len()));
    }
    let declared = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared > max_len {
        return Err(WireError::FrameTooLarge {
            len: declared,
            max: max_len,
        });
    }
    let body = &frame[4..];
    if body.len() != declared {
        return Err(WireError::IncompleteFrame {
            declared,
            actual: body.len(),
        });
    }
    Ok(body)
}

/// Computes the total number of blocks for a file of `size` bytes with `block_size`.
/// A 0-byte file has 0 blocks.
#[must_use]
pub fn total_blocks(size: u64, block_size: u32) -> u32 {
    if size == 0 || block_size == 0 {
        return 0;
    }
    let bs = u64::from(block_size);
    let count = size.div_ceil(bs);
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Normalizes and merges overlapping or adjacent `[start, end)` block ranges into a
/// minimal sorted list of disjoint non-empty intervals. Invalid intervals (`start >= end`)
/// are discarded.
#[must_use]
pub fn merge_block_ranges(ranges: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut valid: Vec<(u32, u32)> = ranges
        .iter()
        .copied()
        .filter(|&(start, end)| start < end)
        .collect();
    valid.sort_unstable_by_key(|&(start, end)| (start, end));

    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(valid.len());
    for (start, end) in valid {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

/// Returns `true` if `block_index` is contained in any merged `[start, end)` interval.
#[must_use]
pub fn ranges_contain_block(merged_ranges: &[(u32, u32)], block_index: u32) -> bool {
    let idx = merged_ranges.partition_point(|&(start, _)| start <= block_index);
    if idx == 0 {
        return false;
    }
    let (start, end) = merged_ranges[idx - 1];
    block_index >= start && block_index < end
}

/// Computes the complement (missing) `[start, end)` block ranges within `[0, total_blocks)`.
#[must_use]
pub fn missing_block_ranges(have_ranges: &[(u32, u32)], total: u32) -> Vec<(u32, u32)> {
    if total == 0 {
        return Vec::new();
    }
    let merged = merge_block_ranges(have_ranges);
    let mut missing = Vec::new();
    let mut cursor = 0u32;

    for (start, end) in merged {
        if start >= total {
            break;
        }
        let clamped_end = end.min(total);
        if start > cursor {
            missing.push((cursor, start));
        }
        if clamped_end > cursor {
            cursor = clamped_end;
        }
    }

    if cursor < total {
        missing.push((cursor, total));
    }
    missing
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn control_msg_round_trip_all_variants() {
        let samples = vec![
            ControlMsg::Hello(Hello {
                version: PROTOCOL_VERSION,
                display_name: "Alice".to_owned(),
                capabilities: 0,
            }),
            ControlMsg::PairRequest {
                ticket_id: [0x42; 16],
            },
            ControlMsg::PairResponse { accepted: true },
            ControlMsg::Chat(ChatMsg {
                msg_id: [1u8; 16],
                seq: 42,
                hlc: Hlc::new(1_700_000_000_000, 3),
                body: "Xin chào RustP2P!".to_owned(),
                reply_to: Some([2u8; 16]),
            }),
            ControlMsg::Ack(Ack {
                msg_id: [1u8; 16],
                kind: AckKind::Delivered,
            }),
            ControlMsg::FileOffer(FileOffer {
                transfer_id: [3u8; 16],
                file_name: "archive.tar.zst".to_owned(),
                size: 5 * 1024 * 1024 * 1024,
                block_size: FILE_BLOCK_SIZE,
                sha256: [0xAB; 32],
                mtime_unix: Some(1_700_000_000),
            }),
            ControlMsg::FileDecision(FileDecision::Accept {
                transfer_id: [3u8; 16],
                have_blocks: vec![(0, 10), (15, 20)],
            }),
            ControlMsg::FileDecision(FileDecision::Reject {
                transfer_id: [3u8; 16],
                reason: RejectReason::NoSpace,
            }),
            ControlMsg::FileCancel {
                transfer_id: [3u8; 16],
                reason: CancelReason::User,
            },
            ControlMsg::Bye {
                reason: ByeReason::Shutdown,
            },
        ];

        for msg in samples {
            let encoded = encode_control_frame(&msg).expect("encode should succeed");
            let decoded = decode_control_frame(&encoded).expect("decode should succeed");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn reject_oversized_and_invalid_frames() {
        // Declared length larger than MAX_CONTROL_FRAME
        let mut fake = Vec::new();
        fake.extend_from_slice(&((MAX_CONTROL_FRAME as u32) + 1).to_be_bytes());
        fake.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            decode_control_frame(&fake),
            Err(WireError::FrameTooLarge { .. })
        ));

        // Truncated header
        assert!(matches!(
            decode_control_frame(&[0, 1]),
            Err(WireError::TruncatedHeader(2))
        ));

        // Chat body exceeding MAX_CHAT_BODY_BYTES
        let too_big_chat = ControlMsg::Chat(ChatMsg {
            msg_id: [0u8; 16],
            seq: 1,
            hlc: Hlc::new(1, 0),
            body: "a".repeat(MAX_CHAT_BODY_BYTES + 1),
            reply_to: None,
        });
        assert!(matches!(
            encode_control_frame(&too_big_chat),
            Err(WireError::ChatBodyTooLong(_))
        ));

        // Wrong protocol version
        let bad_hello = ControlMsg::Hello(Hello {
            version: PROTOCOL_VERSION + 1,
            display_name: "Bob".to_owned(),
            capabilities: 0,
        });
        assert!(matches!(
            encode_control_frame(&bad_hello),
            Err(WireError::UnsupportedVersion(_))
        ));

        // Invalid block range (start >= end)
        let bad_accept = ControlMsg::FileDecision(FileDecision::Accept {
            transfer_id: [0u8; 16],
            have_blocks: vec![(5, 5)],
        });
        assert!(matches!(
            encode_control_frame(&bad_accept),
            Err(WireError::InvalidBlockRange { start: 5, end: 5 })
        ));
    }

    #[test]
    fn file_header_frames_round_trip() {
        let header = FileStreamHeader {
            transfer_id: [9u8; 16],
            start_block: 7,
        };
        let bytes = encode_file_header_frame(&header).expect("encode header");
        let decoded: FileStreamHeader = decode_file_header_frame(&bytes).expect("decode header");
        assert_eq!(decoded, header);

        let block = FileDataFrame::Block(BlockHeader {
            index: 7,
            len: FILE_BLOCK_SIZE,
            sha256: [0x55; 32],
        });
        let bytes = encode_file_header_frame(&block).expect("encode block");
        let decoded: FileDataFrame = decode_file_header_frame(&bytes).expect("decode block");
        assert_eq!(decoded, block);

        let result = FileResult {
            ok: false,
            reason: Some(FailReason::BlockHashMismatch),
        };
        let bytes = encode_file_header_frame(&result).expect("encode result");
        let decoded: FileResult = decode_file_header_frame(&bytes).expect("decode result");
        assert_eq!(decoded, result);
    }

    #[test]
    fn block_range_helpers_basic_cases() {
        assert_eq!(total_blocks(0, FILE_BLOCK_SIZE), 0);
        assert_eq!(total_blocks(1, FILE_BLOCK_SIZE), 1);
        assert_eq!(total_blocks(u64::from(FILE_BLOCK_SIZE), FILE_BLOCK_SIZE), 1);
        assert_eq!(
            total_blocks(u64::from(FILE_BLOCK_SIZE) + 1, FILE_BLOCK_SIZE),
            2
        );

        let merged = merge_block_ranges(&[(5, 8), (0, 3), (3, 5), (10, 12), (9, 9)]);
        assert_eq!(merged, vec![(0, 8), (10, 12)]);
        assert!(ranges_contain_block(&merged, 0));
        assert!(ranges_contain_block(&merged, 7));
        assert!(!ranges_contain_block(&merged, 8));
        assert!(!ranges_contain_block(&merged, 9));
        assert!(ranges_contain_block(&merged, 10));

        assert_eq!(missing_block_ranges(&merged, 15), vec![(8, 10), (12, 15)]);
    }

    proptest! {
        #[test]
        fn prop_decode_control_frame_never_panics_on_arbitrary_bytes(
            data in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            let _ = decode_control_frame(&data);
            let _ = decode_control_payload(&data);
        }

        #[test]
        fn prop_merge_and_missing_block_ranges_preserve_exact_set(
            raw in prop::collection::vec((0u32..64u32, 0u32..64u32), 0..32),
            total in 0u32..64u32,
        ) {
            let mut expected_have = BTreeSet::new();
            for &(s, e) in &raw {
                if s < e {
                    for b in s..e {
                        expected_have.insert(b);
                    }
                }
            }

            let merged = merge_block_ranges(&raw);
            // Verify merged invariants: non-empty, strictly sorted, non-adjacent
            for w in merged.windows(2) {
                prop_assert!(w[0].0 < w[0].1);
                prop_assert!(w[1].0 < w[1].1);
                prop_assert!(w[0].1 < w[1].0);
            }

            let mut actual_have = BTreeSet::new();
            for &(s, e) in &merged {
                for b in s..e {
                    actual_have.insert(b);
                }
            }
            prop_assert_eq!(&actual_have, &expected_have);

            for b in 0..64u32 {
                prop_assert_eq!(ranges_contain_block(&merged, b), expected_have.contains(&b));
            }

            let missing = missing_block_ranges(&raw, total);
            let mut union = BTreeSet::new();
            for &b in &actual_have {
                if b < total {
                    union.insert(b);
                }
            }
            for &(s, e) in &missing {
                prop_assert!(s < e && e <= total);
                for b in s..e {
                    prop_assert!(!actual_have.contains(&b));
                    union.insert(b);
                }
            }
            let all_blocks: BTreeSet<u32> = (0..total).collect();
            prop_assert_eq!(union, all_blocks);
        }
    }
}
