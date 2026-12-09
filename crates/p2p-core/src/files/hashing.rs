//! Zero-OOM streaming SHA-256 hashing (64 KiB chunks) and `(path, size, mtime)` hash cache
//! (SPEC §2, §8.4, §8.6).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};
use shared::limits::FILE_WRITE_CHUNK;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::error::FileError;

/// Metadata snapshot used to detect source file modifications before/during resume (SPEC §8.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileFingerprint {
    pub size: u64,
    pub mtime_unix: Option<u64>,
}

/// Reads metadata for `path`, verifying it exists and is a regular file (SPEC §9.6).
pub async fn inspect_regular_file(path: &Path) -> Result<FileFingerprint, FileError> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => FileError::FileNotFound,
            _ => FileError::Io(e),
        })?;
    if !meta.is_file() {
        return Err(FileError::FileNotFound);
    }
    let mtime_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    Ok(FileFingerprint {
        size: meta.len(),
        mtime_unix,
    })
}

/// Computes the SHA-256 digest of `path` by streaming [`FILE_WRITE_CHUNK`] (64 KiB) chunks.
/// Never loads the whole file into RAM.
pub async fn hash_file_streaming<F>(
    path: &Path,
    mut on_progress: F,
) -> Result<([u8; 32], u64), FileError>
where
    F: FnMut(u64),
{
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => FileError::FileNotFound,
            _ => FileError::Io(e),
        })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FILE_WRITE_CHUNK];
    let mut total_read = 0u64;

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_read = total_read.saturating_add(n as u64);
        on_progress(total_read);
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((digest, total_read))
}

/// Computes the SHA-256 digest of a single block `[offset, offset + len)` by streaming
/// [`FILE_WRITE_CHUNK`] (64 KiB) chunks from `file`. Uses O(1) RAM.
pub async fn hash_block_streaming(
    file: &mut tokio::fs::File,
    offset: u64,
    len: u32,
) -> Result<[u8; 32], FileError> {
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FILE_WRITE_CHUNK];
    let mut remaining = len as usize;

    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = file.read(&mut buf[..to_read]).await?;
        if n == 0 {
            return Err(FileError::SourceModified);
        }
        hasher.update(&buf[..n]);
        remaining -= n;
        tokio::task::yield_now().await;
    }

    Ok(hasher.finalize().into())
}

/// In-memory cache of whole-file SHA-256 hashes keyed by `(canonical_path, size, mtime_unix)`
/// (SPEC §8.4).
#[derive(Debug, Default)]
pub struct FileHashCache {
    entries: HashMap<(PathBuf, u64, Option<u64>), [u8; 32]>,
}

impl FileHashCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cached SHA-256 if `(path, fingerprint)` matches.
    #[must_use]
    pub fn get(&self, path: &Path, fp: FileFingerprint) -> Option<[u8; 32]> {
        self.entries
            .get(&(path.to_path_buf(), fp.size, fp.mtime_unix))
            .copied()
    }

    /// Inserts a computed SHA-256 into the cache.
    pub fn insert(&mut self, path: PathBuf, fp: FileFingerprint, sha256: [u8; 32]) {
        // Bound cache size to prevent unbounded growth in long-running sessions.
        if self.entries.len() >= 1024 {
            self.entries.clear();
        }
        self.entries.insert((path, fp.size, fp.mtime_unix), sha256);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streaming_file_and_block_hash_match_reference() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sample.bin");
        let data: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&path, &data).await.expect("write");

        let expected: [u8; 32] = Sha256::digest(&data).into();
        let mut last_progress = 0u64;
        let (actual, len) = hash_file_streaming(&path, |p| {
            assert!(p >= last_progress);
            last_progress = p;
        })
        .await
        .expect("hash file");

        assert_eq!(len, data.len() as u64);
        assert_eq!(actual, expected);

        let mut f = tokio::fs::File::open(&path).await.expect("open");
        let block_expected: [u8; 32] = Sha256::digest(&data[65536..131072]).into();
        let block_actual = hash_block_streaming(&mut f, 65536, 65536)
            .await
            .expect("hash block");
        assert_eq!(block_actual, block_expected);
    }
}
