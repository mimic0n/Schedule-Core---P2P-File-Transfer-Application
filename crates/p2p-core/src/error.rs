//! Typed error hierarchy for `p2p-core` (SPEC §2, §13).

use shared::ui_types::{ErrorCode, UiError};

/// Top-level error type for `p2p-core`.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
    #[error("identity error: {0}")]
    Identity(#[from] IdentityError),
    #[error("network error: {0}")]
    Net(#[from] NetError),
    #[error("trust/pairing error: {0}")]
    Trust(#[from] TrustError),
    #[error("file transfer error: {0}")]
    File(#[from] FileError),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("wire protocol error: {0}")]
    Wire(#[from] shared::wire::WireError),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Errors returned by the QUIC/iroh transport, framing codec, and session manager.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("failed to bind iroh endpoint: {0}")]
    EndpointBind(String),
    #[error("failed to configure mDNS discovery: {0}")]
    Mdns(String),
    #[error("failed to connect to peer: {0}")]
    Connect(String),
    #[error("stream I/O error: {0}")]
    StreamIo(String),
    #[error("unexpected end of stream")]
    UnexpectedEof,
    #[error("invalid stream kind byte: 0x{0:02x}")]
    InvalidStreamKind(u8),
    #[error("wire error: {0}")]
    Wire(#[from] shared::wire::WireError),
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),
    #[error("handshake timed out")]
    HandshakeTimeout,
    #[error("connection closed by peer (code {code:?})")]
    Closed {
        code: Option<shared::wire::CloseCode>,
    },
    #[error("peer is not connected")]
    PeerOffline,
    #[error("peer is not in contacts")]
    UnknownPeer,
    #[error("pairing request was rejected")]
    PairingRejected,
    #[error("node is shutting down")]
    Shutdown,
}

/// Errors returned by contact management, pairing ticket handling, and Safety Number generation.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("invalid pairing ticket: {0}")]
    InvalidTicket(String),
    #[error("cannot pair with own identity")]
    SelfPairing,
    #[error("pairing ticket expired or already used")]
    TicketExpiredOrUsed,
    #[error("pairing request not found or already resolved")]
    PairingRequestNotFound,
    #[error("contact not found")]
    ContactNotFound,
    #[error("QR code generation failed: {0}")]
    QrCode(String),
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
}

/// Errors returned by the streaming file transfer engine (SPEC §8.4–§8.6, §9.5).
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("source file not found or not a regular file")]
    FileNotFound,
    #[error("file size {size} exceeds configured limit {max}")]
    FileTooLarge { size: u64, max: u64 },
    #[error("insufficient disk space: required {required} bytes, available {available} bytes")]
    InsufficientDiskSpace { required: u64, available: u64 },
    #[error("transfer not found")]
    TransferNotFound,
    #[error("invalid transfer state transition: {from:?} -> {to:?}")]
    InvalidStateTransition {
        from: shared::ui_types::TransferState,
        to: shared::ui_types::TransferState,
    },
    #[error("source file was modified during transfer")]
    SourceModified,
    #[error("block {index} SHA-256 hash mismatch")]
    BlockHashMismatch { index: u32 },
    #[error("whole-file SHA-256 hash mismatch after transfer")]
    FileHashMismatch,
    #[error("invalid block index {index} (total blocks {total})")]
    InvalidBlockIndex { index: u32, total: u32 },
    #[error("invalid block length {actual} for block {index} (expected {expected})")]
    InvalidBlockLength {
        index: u32,
        expected: u32,
        actual: u32,
    },
    #[error("unsafe destination path outside download directory")]
    UnsafePath,
    #[error("transfer cancelled")]
    Cancelled,
    #[error("transfer paused")]
    Paused,
    #[error("file I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wire protocol error: {0}")]
    Wire(#[from] shared::wire::WireError),
    #[error("network error: {0}")]
    Net(#[from] NetError),
    #[error("storage error: {0}")]
    Store(#[from] StoreError),
}

/// Errors returned by the SQLite/SQLCipher persistence layer (`Store`).
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database migration error: {0}")]
    Migration(#[from] rusqlite_migration::Error),
    #[error("blocking storage task failed: {0}")]
    TaskJoin(String),
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database key invalid or database corrupted")]
    InvalidKeyOrCorrupt,
    #[error("corrupted or unexpected database row: {0}")]
    InvalidData(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Errors returned by identity key generation, keyring access, and encrypted fallback store.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("OS keyring error: {0}")]
    Keyring(String),
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
    #[error("invalid encrypted key file format")]
    InvalidKeyFileFormat,
    #[error("wrong passphrase or corrupted encrypted key file")]
    DecryptionFailed,
    #[error("key file I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<&CoreError> for UiError {
    fn from(err: &CoreError) -> Self {
        match err {
            CoreError::Store(_) | CoreError::Trust(TrustError::Store(_)) => {
                UiError::new(ErrorCode::StorageError, err.to_string())
            }
            CoreError::Identity(_) => UiError::new(ErrorCode::PermissionDenied, err.to_string()),
            CoreError::Net(NetError::PeerOffline) => {
                UiError::new(ErrorCode::PeerOffline, err.to_string())
            }
            CoreError::Net(NetError::UnknownPeer | NetError::PairingRejected) => {
                UiError::new(ErrorCode::PermissionDenied, err.to_string())
            }
            CoreError::Net(_) => UiError::new(ErrorCode::NetworkError, err.to_string()),
            CoreError::Trust(TrustError::InvalidTicket(_) | TrustError::TicketExpiredOrUsed) => {
                UiError::new(ErrorCode::InvalidTicket, err.to_string())
            }
            CoreError::Trust(TrustError::ContactNotFound | TrustError::PairingRequestNotFound) => {
                UiError::new(ErrorCode::PeerNotFound, err.to_string())
            }
            CoreError::Trust(TrustError::SelfPairing) => {
                UiError::new(ErrorCode::InvalidInput, err.to_string())
            }
            CoreError::Trust(TrustError::QrCode(_)) => {
                UiError::new(ErrorCode::InternalError, err.to_string())
            }
            CoreError::File(FileError::FileNotFound) => {
                UiError::new(ErrorCode::FileNotFound, err.to_string())
            }
            CoreError::File(FileError::FileTooLarge { .. }) => {
                UiError::new(ErrorCode::FileTooLarge, err.to_string())
            }
            CoreError::File(FileError::InsufficientDiskSpace { .. }) => {
                UiError::new(ErrorCode::InsufficientDiskSpace, err.to_string())
            }
            CoreError::File(FileError::TransferNotFound) => {
                UiError::new(ErrorCode::TransferNotFound, err.to_string())
            }
            CoreError::File(FileError::UnsafePath) => {
                UiError::new(ErrorCode::PermissionDenied, err.to_string())
            }
            CoreError::File(FileError::Net(_)) => {
                UiError::new(ErrorCode::NetworkError, err.to_string())
            }
            CoreError::File(FileError::Store(_) | FileError::Io(_)) => {
                UiError::new(ErrorCode::StorageError, err.to_string())
            }
            CoreError::File(_) => UiError::new(ErrorCode::InternalError, err.to_string()),
            CoreError::Crypto(_) => UiError::new(ErrorCode::PermissionDenied, err.to_string()),
            CoreError::Wire(_) | CoreError::InvalidInput(_) => {
                UiError::new(ErrorCode::InvalidInput, err.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_error_maps_to_stable_ui_error_code() {
        let err = CoreError::InvalidInput("empty display name".to_owned());
        let ui = UiError::from(&err);
        assert_eq!(ui.code, ErrorCode::InvalidInput);
        assert!(ui.message.contains("empty display name"));

        let id_err = CoreError::Identity(IdentityError::DecryptionFailed);
        let ui = UiError::from(&id_err);
        assert_eq!(ui.code, ErrorCode::PermissionDenied);
    }
}
