//! Streaming file sender with 1 MiB block hashing, 64 KiB chunked I/O, resume skipping,
//! and source-file modification detection (SPEC §7.5, §8.4, §8.6).

use std::path::PathBuf;

use shared::ids::TransferId;
use shared::limits::FILE_WRITE_CHUNK;
use shared::wire::{
    BlockHeader, FailReason, FileDataFrame, FileResult, FileStreamHeader, missing_block_ranges,
    total_blocks,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::error::FileError;
use crate::files::bandwidth::BandwidthLimiter;
use crate::files::hashing::{hash_block_streaming, hash_file_streaming, inspect_regular_file};
use crate::files::state::{block_offset, expected_block_len};
use crate::net::codec::{read_file_frame, write_file_frame};

/// Immutable parameters describing an outgoing file transfer.
#[derive(Debug, Clone)]
pub struct SenderTransferSpec {
    pub transfer_id: TransferId,
    pub path: PathBuf,
    pub size: u64,
    pub block_size: u32,
    pub sha256: [u8; 32],
    pub src_mtime: Option<u64>,
}

/// Summary returned when the receiver verifies and accepts a completed file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendOutcome {
    /// Number of blocks actually transmitted during this stream (excludes skipped resume blocks).
    pub blocks_sent: u32,
    pub bytes_total: u64,
}

/// Verifies that the source file has not been modified since the original `FileOffer`
/// (SPEC §8.6: check `(size, mtime)`; if `mtime` changed, re-hash and compare with offer SHA-256).
pub async fn verify_source_unchanged(spec: &SenderTransferSpec) -> Result<(), FileError> {
    let fp = inspect_regular_file(&spec.path).await?;
    if fp.size != spec.size {
        return Err(FileError::SourceModified);
    }
    if fp.mtime_unix != spec.src_mtime {
        let (recomputed, _) = hash_file_streaming(&spec.path, |_| {}).await?;
        if recomputed != spec.sha256 {
            return Err(FileError::SourceModified);
        }
    }
    Ok(())
}

/// Streams only the missing blocks (complement of `have_blocks`) over `(send_stream, recv_stream)`
/// using constant O(1) memory (`FILE_WRITE_CHUNK = 64 KiB` buffer).
///
/// The caller is responsible for writing `StreamKind::File` (`0x02`) and setting
/// `FILE_STREAM_PRIORITY` before calling this function (on QUIC streams).
pub async fn stream_file_blocks<W, R, F>(
    spec: &SenderTransferSpec,
    have_blocks: &[(u32, u32)],
    send_stream: &mut W,
    recv_stream: &mut R,
    cancel: &CancellationToken,
    on_progress: F,
) -> Result<SendOutcome, FileError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    F: FnMut(u64),
{
    stream_file_blocks_with_limiter(
        spec,
        have_blocks,
        send_stream,
        recv_stream,
        cancel,
        None,
        on_progress,
    )
    .await
}

/// Same as [`stream_file_blocks`], with an optional shared [`BandwidthLimiter`] (SPEC §19.1).
pub async fn stream_file_blocks_with_limiter<W, R, F>(
    spec: &SenderTransferSpec,
    have_blocks: &[(u32, u32)],
    send_stream: &mut W,
    recv_stream: &mut R,
    cancel: &CancellationToken,
    limiter: Option<&BandwidthLimiter>,
    mut on_progress: F,
) -> Result<SendOutcome, FileError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    F: FnMut(u64),
{
    verify_source_unchanged(spec).await?;

    let total = total_blocks(spec.size, spec.block_size);
    let missing = missing_block_ranges(have_blocks, total);
    let start_block = missing.first().map_or(0, |&(s, _)| s);

    // Compute bytes already verified at receiver for accurate progress reporting on resume.
    let mut bytes_done: u64 = 0;
    for &(s, e) in have_blocks {
        for idx in s..e.min(total) {
            if let Ok(blen) = expected_block_len(spec.size, spec.block_size, idx) {
                bytes_done = bytes_done.saturating_add(u64::from(blen));
            }
        }
    }
    on_progress(bytes_done);

    let header = FileStreamHeader {
        transfer_id: spec.transfer_id,
        start_block,
    };
    write_file_frame(send_stream, &header)
        .await
        .map_err(FileError::Net)?;

    let mut file = tokio::fs::File::open(&spec.path)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => FileError::FileNotFound,
            _ => FileError::Io(e),
        })?;

    let mut chunk_buf = vec![0u8; FILE_WRITE_CHUNK];
    let mut blocks_sent = 0u32;

    for (range_start, range_end) in missing {
        for block_idx in range_start..range_end {
            if cancel.is_cancelled() {
                return Err(FileError::Cancelled);
            }

            let offset = block_offset(block_idx, spec.block_size);
            let len = expected_block_len(spec.size, spec.block_size, block_idx)?;
            let block_sha256 = hash_block_streaming(&mut file, offset, len).await?;

            let frame = FileDataFrame::Block(BlockHeader {
                index: block_idx,
                len,
                sha256: block_sha256,
            });
            write_file_frame(send_stream, &frame)
                .await
                .map_err(FileError::Net)?;

            // Stream raw block payload in 64 KiB chunks.
            file.seek(std::io::SeekFrom::Start(offset)).await?;
            let mut remaining = len as usize;
            while remaining > 0 {
                if cancel.is_cancelled() {
                    return Err(FileError::Cancelled);
                }
                let to_read = remaining.min(chunk_buf.len());
                let n = file.read(&mut chunk_buf[..to_read]).await?;
                if n == 0 {
                    return Err(FileError::SourceModified);
                }
                if let Some(lim) = limiter {
                    lim.acquire(n, cancel).await?;
                }
                send_stream
                    .write_all(&chunk_buf[..n])
                    .await
                    .map_err(|e| FileError::Net(crate::error::NetError::StreamIo(e.to_string())))?;
                remaining -= n;
                bytes_done = bytes_done.saturating_add(n as u64);
                on_progress(bytes_done);
                tokio::task::yield_now().await;
            }

            blocks_sent = blocks_sent.saturating_add(1);
        }
    }

    write_file_frame(send_stream, &FileDataFrame::EndMarker)
        .await
        .map_err(FileError::Net)?;
    send_stream
        .flush()
        .await
        .map_err(|e| FileError::Net(crate::error::NetError::StreamIo(e.to_string())))?;

    let result: FileResult = read_file_frame(recv_stream).await.map_err(FileError::Net)?;
    if result.ok {
        return Ok(SendOutcome {
            blocks_sent,
            bytes_total: spec.size,
        });
    }

    Err(match result.reason {
        Some(FailReason::BlockHashMismatch) => FileError::BlockHashMismatch { index: 0 },
        Some(FailReason::FileHashMismatch) => FileError::FileHashMismatch,
        Some(FailReason::Cancelled) => FileError::Cancelled,
        Some(FailReason::InvalidBlockIndex) => FileError::InvalidBlockIndex { index: 0, total },
        Some(FailReason::UnexpectedEof) => FileError::Net(crate::error::NetError::UnexpectedEof),
        Some(FailReason::IoError) | None => FileError::Io(std::io::Error::other(
            "receiver reported file transfer failure",
        )),
    })
}
