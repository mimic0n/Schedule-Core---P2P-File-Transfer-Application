//! Streaming file receiver with per-block SHA-256 verification, batched SQLite resume
//! persistence, whole-file verification, and atomic `.part` promotion (SPEC §7.5, §8.4–§8.6).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use shared::ids::TransferId;
use shared::limits::FILE_WRITE_CHUNK;
use shared::wire::{
    FailReason, FileDataFrame, FileResult, FileStreamHeader, missing_block_ranges, total_blocks,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::error::{FileError, NetError};
use crate::files::bandwidth::BandwidthLimiter;
use crate::files::hashing::hash_file_streaming;
use crate::files::sanitize::{
    part_file_path, resolve_safe_destination, resolve_safe_relative_destination,
};
use crate::files::state::{block_offset, expected_block_len};
use crate::net::codec::{read_file_frame, write_file_frame};
use crate::store::Store;

/// Batch threshold for flushing verified block ranges to SQLite (SPEC §8.6: ~32 blocks or 1s).
const VERIFIED_FLUSH_BATCH_BLOCKS: usize = 32;
const VERIFIED_FLUSH_INTERVAL: Duration = Duration::from_secs(1);

/// Immutable parameters describing an accepted incoming file transfer.
#[derive(Debug, Clone)]
pub struct ReceiverTransferSpec {
    pub transfer_id: TransferId,
    pub file_name: String,
    pub size: u64,
    pub block_size: u32,
    pub sha256: [u8; 32],
    pub download_dir: PathBuf,
    /// Optional POSIX relative path for folder transfers (SPEC §19.1).
    pub relative_path: Option<String>,
}

/// Summary returned when an incoming file passes full-file verification and atomic rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveOutcome {
    pub final_path: PathBuf,
    pub bytes_total: u64,
}

/// Receives blocks from `recv_stream`, verifies each 1 MiB block's SHA-256 before recording
/// it in SQLite `transfer_blocks`, verifies the complete `.part` file's SHA-256, atomically
/// renames `.part` into the sanitized destination path, and writes `FileResult` on `send_stream`.
///
/// Uses O(1) RAM (`FILE_WRITE_CHUNK = 64 KiB` buffer).
pub async fn receive_file_blocks<R, W, F>(
    spec: &ReceiverTransferSpec,
    store: &Store,
    recv_stream: &mut R,
    send_stream: &mut W,
    cancel: &CancellationToken,
    mut on_progress: F,
) -> Result<ReceiveOutcome, FileError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(u64),
{
    let header: FileStreamHeader = read_file_frame(recv_stream).await.map_err(FileError::Net)?;
    if header.transfer_id != spec.transfer_id {
        let _ = write_file_frame(
            send_stream,
            &FileResult {
                ok: false,
                reason: Some(FailReason::InvalidBlockIndex),
            },
        )
        .await;
        return Err(FileError::TransferNotFound);
    }

    receive_file_blocks_after_header(
        spec,
        store,
        recv_stream,
        send_stream,
        cancel,
        &mut on_progress,
    )
    .await
}

/// Same as [`receive_file_blocks`], for callers that already read and routed `FileStreamHeader`
/// (e.g., `Node` routing an incoming QUIC `StreamKind::File` stream by `header.transfer_id`).
pub async fn receive_file_blocks_after_header<R, W, F>(
    spec: &ReceiverTransferSpec,
    store: &Store,
    recv_stream: &mut R,
    send_stream: &mut W,
    cancel: &CancellationToken,
    on_progress: &mut F,
) -> Result<ReceiveOutcome, FileError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(u64),
{
    receive_file_blocks_after_header_with_limiter(
        spec,
        store,
        recv_stream,
        send_stream,
        cancel,
        None,
        on_progress,
    )
    .await
}

/// Same as [`receive_file_blocks_after_header`], with an optional shared [`BandwidthLimiter`]
/// (SPEC §19.1).
pub async fn receive_file_blocks_after_header_with_limiter<R, W, F>(
    spec: &ReceiverTransferSpec,
    store: &Store,
    recv_stream: &mut R,
    send_stream: &mut W,
    cancel: &CancellationToken,
    limiter: Option<&BandwidthLimiter>,
    on_progress: &mut F,
) -> Result<ReceiveOutcome, FileError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(u64),
{
    let part_path = part_file_path(&spec.download_dir, &spec.transfer_id)?;
    let mut part_file = tokio::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&part_path)
        .await?;

    let total = total_blocks(spec.size, spec.block_size);
    let existing_ranges = store.get_verified_blocks(spec.transfer_id).await?;
    let mut bytes_done: u64 = 0;
    for &(s, e) in &existing_ranges {
        for idx in s..e.min(total) {
            if let Ok(blen) = expected_block_len(spec.size, spec.block_size, idx) {
                bytes_done = bytes_done.saturating_add(u64::from(blen));
            }
        }
    }
    on_progress(bytes_done);

    let mut chunk_buf = vec![0u8; FILE_WRITE_CHUNK];
    let mut pending_verified: Vec<(u32, u32)> = Vec::with_capacity(VERIFIED_FLUSH_BATCH_BLOCKS);
    let mut last_flush = Instant::now();

    loop {
        if cancel.is_cancelled() {
            flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
            let _ = part_file.flush().await;
            let _ = write_file_frame(
                send_stream,
                &FileResult {
                    ok: false,
                    reason: Some(FailReason::Cancelled),
                },
            )
            .await;
            return Err(FileError::Cancelled);
        }

        let frame: FileDataFrame = match read_file_frame(recv_stream).await {
            Ok(f) => f,
            Err(err) => {
                // Flush all already-verified blocks so resume skips them cleanly!
                flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
                let _ = part_file.flush().await;
                return Err(FileError::Net(err));
            }
        };

        let bh = match frame {
            FileDataFrame::EndMarker => break,
            FileDataFrame::Block(bh) => bh,
        };

        if let Err(wire_err) = bh.validate(spec.block_size) {
            flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
            let _ = write_file_frame(
                send_stream,
                &FileResult {
                    ok: false,
                    reason: Some(FailReason::InvalidBlockIndex),
                },
            )
            .await;
            return Err(FileError::Wire(wire_err));
        }

        let expected_len = match expected_block_len(spec.size, spec.block_size, bh.index) {
            Ok(l) => l,
            Err(err) => {
                flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
                let _ = write_file_frame(
                    send_stream,
                    &FileResult {
                        ok: false,
                        reason: Some(FailReason::InvalidBlockIndex),
                    },
                )
                .await;
                return Err(err);
            }
        };

        if bh.len != expected_len {
            flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
            let _ = write_file_frame(
                send_stream,
                &FileResult {
                    ok: false,
                    reason: Some(FailReason::InvalidBlockIndex),
                },
            )
            .await;
            return Err(FileError::InvalidBlockLength {
                index: bh.index,
                expected: expected_len,
                actual: bh.len,
            });
        }

        let offset = block_offset(bh.index, spec.block_size);
        part_file.seek(std::io::SeekFrom::Start(offset)).await?;

        let mut hasher = Sha256::new();
        let mut remaining = bh.len as usize;
        while remaining > 0 {
            if cancel.is_cancelled() {
                flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
                let _ = part_file.flush().await;
                return Err(FileError::Cancelled);
            }
            let to_read = remaining.min(chunk_buf.len());
            let read_res = recv_stream.read(&mut chunk_buf[..to_read]).await;
            match read_res {
                Ok(0) => {
                    flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
                    let _ = part_file.flush().await;
                    return Err(FileError::Net(NetError::UnexpectedEof));
                }
                Ok(n) => {
                    if let Some(lim) = limiter {
                        if let Err(err) = lim.acquire(n, cancel).await {
                            flush_verified_batch(store, spec.transfer_id, &mut pending_verified)
                                .await?;
                            let _ = part_file.flush().await;
                            return Err(err);
                        }
                    }
                    hasher.update(&chunk_buf[..n]);
                    part_file.write_all(&chunk_buf[..n]).await?;
                    remaining -= n;
                    tokio::task::yield_now().await;
                }
                Err(e) => {
                    flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
                    let _ = part_file.flush().await;
                    return Err(FileError::Net(NetError::StreamIo(e.to_string())));
                }
            }
        }

        let actual_hash: [u8; 32] = hasher.finalize().into();
        if actual_hash != bh.sha256 {
            // Do NOT record corrupted block as verified.
            flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
            let _ = part_file.flush().await;
            let _ = write_file_frame(
                send_stream,
                &FileResult {
                    ok: false,
                    reason: Some(FailReason::BlockHashMismatch),
                },
            )
            .await;
            return Err(FileError::BlockHashMismatch { index: bh.index });
        }

        pending_verified.push((bh.index, bh.index.saturating_add(1)));
        bytes_done = bytes_done.saturating_add(u64::from(bh.len));
        on_progress(bytes_done);

        if pending_verified.len() >= VERIFIED_FLUSH_BATCH_BLOCKS
            || last_flush.elapsed() >= VERIFIED_FLUSH_INTERVAL
        {
            part_file.flush().await?;
            flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;
            last_flush = Instant::now();
        }
    }

    // Finalize writes and flush all remaining verified blocks.
    part_file.set_len(spec.size).await?;
    part_file.flush().await?;
    drop(part_file);
    flush_verified_batch(store, spec.transfer_id, &mut pending_verified).await?;

    // Check completeness: every block in [0, total) must be verified.
    let all_verified = store.get_verified_blocks(spec.transfer_id).await?;
    if !missing_block_ranges(&all_verified, total).is_empty() {
        return Err(FileError::Net(NetError::UnexpectedEof));
    }

    // Whole-file SHA-256 verification (SPEC §8.4 step 5).
    let (actual_file_sha, _) = hash_file_streaming(&part_path, |_| {}).await?;
    if actual_file_sha != spec.sha256 {
        let _ = write_file_frame(
            send_stream,
            &FileResult {
                ok: false,
                reason: Some(FailReason::FileHashMismatch),
            },
        )
        .await;
        return Err(FileError::FileHashMismatch);
    }

    // Atomic rename `.part` -> sanitized final destination (SPEC §8.4, §9.5, §19.1).
    let final_path = match spec.relative_path.as_deref() {
        Some(rel) => resolve_safe_relative_destination(&spec.download_dir, rel)?,
        None => resolve_safe_destination(&spec.download_dir, &spec.file_name)?,
    };
    tokio::fs::rename(&part_path, &final_path).await?;
    store.clear_verified_blocks(spec.transfer_id).await?;

    write_file_frame(
        send_stream,
        &FileResult {
            ok: true,
            reason: None,
        },
    )
    .await
    .map_err(FileError::Net)?;

    Ok(ReceiveOutcome {
        final_path,
        bytes_total: spec.size,
    })
}

async fn flush_verified_batch(
    store: &Store,
    transfer_id: TransferId,
    pending: &mut Vec<(u32, u32)>,
) -> Result<(), FileError> {
    if pending.is_empty() {
        return Ok(());
    }
    let batch = std::mem::take(pending);
    store.record_verified_blocks(transfer_id, batch).await?;
    Ok(())
}
