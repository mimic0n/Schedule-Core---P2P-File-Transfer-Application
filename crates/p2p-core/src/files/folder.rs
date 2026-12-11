//! Asynchronous folder scanner for Manifest-based folder transfers (SPEC §19.1).
//!
//! Enforces `MAX_FOLDER_DEPTH`, `MAX_FOLDER_FILES`, rejects root symlinks, and skips
//! nested symlinks so cyclic links or out-of-tree files can never be transmitted.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};
use shared::limits::{MAX_FOLDER_DEPTH, MAX_FOLDER_FILES};

use crate::error::FileError;
use crate::files::sanitize::{FALLBACK_FILENAME, sanitize_filename};

/// Metadata for a single regular file discovered inside a scanned folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedFile {
    pub abs_path: PathBuf,
    /// Sanitized POSIX-normalized relative path including the root folder name (e.g. `docs/sub/a.txt`).
    pub relative_path: String,
    pub file_name: String,
    pub size: u64,
    pub mtime_unix: Option<u64>,
}

/// Complete deterministic manifest of a scanned folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedFolder {
    pub root_name: String,
    pub files: Vec<ScannedFile>,
    pub total_bytes: u64,
    pub manifest_sha256: [u8; 32],
}

/// Recursively scans `root_dir` using an explicit stack (no async recursion), skipping symlinks
/// and enforcing `MAX_FOLDER_DEPTH` and `MAX_FOLDER_FILES` (SPEC §19.1).
pub async fn scan_folder(root_dir: &Path) -> Result<ScannedFolder, FileError> {
    let root_meta = tokio::fs::symlink_metadata(root_dir)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => FileError::FileNotFound,
            _ => FileError::Io(e),
        })?;
    if root_meta.file_type().is_symlink() {
        return Err(FileError::UnsafePath);
    }
    if !root_meta.is_dir() {
        return Err(FileError::FileNotFound);
    }

    let root_name = root_dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(sanitize_filename)
        .unwrap_or_else(|| FALLBACK_FILENAME.to_owned());

    let mut files: Vec<ScannedFile> = Vec::new();
    let mut total_bytes: u64 = 0;

    // Stack holds (directory_path, relative_prefix_segments, current_depth).
    // Root directory is at depth 1 (root_name itself counts as 1 segment).
    let mut stack: Vec<(PathBuf, Vec<String>, usize)> =
        vec![(root_dir.to_path_buf(), vec![root_name.clone()], 1)];

    while let Some((dir_path, rel_segments, depth)) = stack.pop() {
        let mut entries = tokio::fs::read_dir(&dir_path).await?;
        while let Some(entry) = entries.next_entry().await? {
            let entry_path = entry.path();
            let meta = tokio::fs::symlink_metadata(&entry_path).await?;
            // Skip all symlinks to prevent cycles or exfiltrating files outside root_dir.
            if meta.file_type().is_symlink() {
                tracing::debug!("skipping symlink during folder scan");
                continue;
            }

            let raw_name = entry.file_name();
            let Some(name_str) = raw_name.to_str() else {
                continue;
            };
            let clean_seg = sanitize_filename(name_str);

            if meta.is_dir() {
                let next_depth = depth + 1;
                if next_depth > MAX_FOLDER_DEPTH {
                    return Err(FileError::UnsafePath);
                }
                let mut next_segments = rel_segments.clone();
                next_segments.push(clean_seg);
                stack.push((entry_path, next_segments, next_depth));
            } else if meta.is_file() {
                if depth + 1 > MAX_FOLDER_DEPTH {
                    return Err(FileError::UnsafePath);
                }
                if files.len() >= MAX_FOLDER_FILES {
                    return Err(FileError::UnsafePath);
                }
                let size = meta.len();
                let mtime_unix = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());

                let mut full_segments = rel_segments.clone();
                full_segments.push(clean_seg.clone());
                let relative_path = full_segments.join("/");

                total_bytes = total_bytes.saturating_add(size);
                files.push(ScannedFile {
                    abs_path: entry_path,
                    relative_path,
                    file_name: clean_seg,
                    size,
                    mtime_unix,
                });
            }
        }
    }

    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    let mut hasher = Sha256::new();
    hasher.update(b"rustp2p-folder-manifest-v1");
    hasher.update(root_name.as_bytes());
    for f in &files {
        hasher.update(b"\0");
        hasher.update(f.relative_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(f.size.to_be_bytes());
    }
    let manifest_sha256: [u8; 32] = hasher.finalize().into();

    Ok(ScannedFolder {
        root_name,
        files,
        total_bytes,
        manifest_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scans_nested_directories_deterministically() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("project");
        std::fs::create_dir_all(root.join("sub/deep")).expect("mkdir");
        std::fs::write(root.join("a.txt"), b"hello").expect("write a");
        std::fs::write(root.join("sub/b.bin"), b"1234567890").expect("write b");
        std::fs::write(root.join("sub/deep/c.md"), b"ok").expect("write c");

        let scanned = scan_folder(&root).await.expect("scan");
        assert_eq!(scanned.root_name, "project");
        assert_eq!(scanned.files.len(), 3);
        assert_eq!(scanned.total_bytes, 17);
        let rels: Vec<&str> = scanned
            .files
            .iter()
            .map(|f| f.relative_path.as_str())
            .collect();
        assert_eq!(
            rels,
            vec![
                "project/a.txt",
                "project/sub/b.bin",
                "project/sub/deep/c.md"
            ]
        );

        let scanned2 = scan_folder(&root).await.expect("scan 2");
        assert_eq!(scanned.manifest_sha256, scanned2.manifest_sha256);
    }

    #[tokio::test]
    async fn rejects_excessive_nesting_depth() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut cur = tmp.path().join("deep");
        for i in 0..=MAX_FOLDER_DEPTH {
            cur = cur.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&cur).expect("mkdir deep");
        std::fs::write(cur.join("leaf.txt"), b"x").expect("write leaf");

        let res = scan_folder(&tmp.path().join("deep")).await;
        assert!(matches!(res, Err(FileError::UnsafePath)));
    }
}
