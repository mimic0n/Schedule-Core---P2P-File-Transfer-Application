//! File transfer state machine and block geometry helpers (SPEC §8.5).

use shared::ui_types::TransferState;
use shared::wire::total_blocks;

use crate::error::FileError;

/// Returns `true` if `state` is a terminal state from which automatic progress stops.
#[must_use]
pub const fn is_terminal(state: TransferState) -> bool {
    matches!(
        state,
        TransferState::Rejected
            | TransferState::Completed
            | TransferState::Failed
            | TransferState::Cancelled
    )
}

/// Validates a state transition in the file transfer state machine (SPEC §8.5):
/// `Preparing → Offered → (Rejected | Accepted) → Transferring ⇄ Paused → Verifying → (Completed | Failed | Cancelled)`
///
/// Resume transitions `Paused -> Transferring` and `Accepted -> Transferring` are permitted,
/// and any non-terminal state may transition to `Failed` or `Cancelled`.
pub fn validate_transition(from: TransferState, to: TransferState) -> Result<(), FileError> {
    if from == to {
        return Ok(());
    }

    let allowed = match (from, to) {
        // Happy path
        (TransferState::Preparing, TransferState::Offered)
        | (TransferState::Offered, TransferState::Rejected | TransferState::Accepted)
        | (TransferState::Accepted, TransferState::Transferring | TransferState::Paused)
        | (TransferState::Transferring, TransferState::Paused | TransferState::Verifying)
        | (TransferState::Paused, TransferState::Transferring | TransferState::Accepted)
        | (TransferState::Verifying, TransferState::Completed) => true,

        // Any non-terminal state can fail or be cancelled
        (s, TransferState::Failed | TransferState::Cancelled) if !is_terminal(s) => true,

        // Retry/resume from Failed back to Offered or Transferring
        (TransferState::Failed, TransferState::Offered | TransferState::Transferring) => true,

        _ => false,
    };

    if allowed {
        Ok(())
    } else {
        Err(FileError::InvalidStateTransition { from, to })
    }
}

/// Computes the exact expected byte length of `block_index` for a file of `file_size` bytes
/// divided into `block_size`-byte blocks. Returns `Err(InvalidBlockIndex)` if out of bounds.
pub fn expected_block_len(
    file_size: u64,
    block_size: u32,
    block_index: u32,
) -> Result<u32, FileError> {
    let total = total_blocks(file_size, block_size);
    if block_index >= total {
        return Err(FileError::InvalidBlockIndex {
            index: block_index,
            total,
        });
    }
    let bs = u64::from(block_size);
    let offset = u64::from(block_index).saturating_mul(bs);
    let remaining = file_size.saturating_sub(offset);
    let len = remaining.min(bs);
    u32::try_from(len).map_err(|_| FileError::InvalidBlockLength {
        index: block_index,
        expected: block_size,
        actual: u32::MAX,
    })
}

/// Computes the byte offset of `block_index` inside a file.
#[must_use]
pub fn block_offset(block_index: u32, block_size: u32) -> u64 {
    u64::from(block_index).saturating_mul(u64::from(block_size))
}

#[cfg(test)]
mod tests {
    use shared::limits::FILE_BLOCK_SIZE;

    use super::*;

    #[test]
    fn state_machine_valid_and_invalid_transitions() {
        assert!(validate_transition(TransferState::Preparing, TransferState::Offered).is_ok());
        assert!(validate_transition(TransferState::Offered, TransferState::Accepted).is_ok());
        assert!(validate_transition(TransferState::Offered, TransferState::Rejected).is_ok());
        assert!(validate_transition(TransferState::Accepted, TransferState::Transferring).is_ok());
        assert!(validate_transition(TransferState::Transferring, TransferState::Paused).is_ok());
        assert!(validate_transition(TransferState::Paused, TransferState::Transferring).is_ok());
        assert!(validate_transition(TransferState::Transferring, TransferState::Verifying).is_ok());
        assert!(validate_transition(TransferState::Verifying, TransferState::Completed).is_ok());
        assert!(validate_transition(TransferState::Transferring, TransferState::Cancelled).is_ok());

        // Terminal states cannot jump arbitrarily
        assert!(
            validate_transition(TransferState::Completed, TransferState::Transferring).is_err()
        );
        assert!(validate_transition(TransferState::Rejected, TransferState::Accepted).is_err());
        assert!(validate_transition(TransferState::Preparing, TransferState::Completed).is_err());
    }

    #[test]
    fn expected_block_len_handles_last_partial_block_and_bounds() {
        let size = u64::from(FILE_BLOCK_SIZE) * 2 + 123;
        assert_eq!(
            expected_block_len(size, FILE_BLOCK_SIZE, 0).expect("b0"),
            FILE_BLOCK_SIZE
        );
        assert_eq!(
            expected_block_len(size, FILE_BLOCK_SIZE, 1).expect("b1"),
            FILE_BLOCK_SIZE
        );
        assert_eq!(
            expected_block_len(size, FILE_BLOCK_SIZE, 2).expect("b2"),
            123
        );
        assert!(matches!(
            expected_block_len(size, FILE_BLOCK_SIZE, 3),
            Err(FileError::InvalidBlockIndex { index: 3, total: 3 })
        ));
        assert!(matches!(
            expected_block_len(0, FILE_BLOCK_SIZE, 0),
            Err(FileError::InvalidBlockIndex { index: 0, total: 0 })
        ));
    }
}
