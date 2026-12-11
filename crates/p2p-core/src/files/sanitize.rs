//! Receiver-side filename sanitization, path traversal defense, collision resolution,
//! and orphan `.part` cleanup (SPEC §8.6, §9.5).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use shared::ids::{TransferId, to_hex};
use shared::limits::{MAX_FILENAME_BYTES, MAX_FOLDER_DEPTH, MAX_RELATIVE_PATH_BYTES};

use crate::error::FileError;

/// Fallback filename used when an untrusted peer name sanitizes to empty (SPEC §9.5).
pub const FALLBACK_FILENAME: &str = "tep-khong-ten";

/// Windows reserved DOS device base names (case-insensitive, with or without extension).
const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes an untrusted filename received from a peer (SPEC §9.5):
/// 1. Extracts only the final path segment (splitting on both `/` and `\`).
/// 2. Strips control characters (`\0`..`\x1f`, `\x7f`) and Windows-forbidden characters (`<>:"|?*`).
/// 3. Trims leading/trailing whitespace and trailing dots.
/// 4. Rejects `.` / `..` segments.
/// 5. Guards against Windows reserved device names (`CON`, `NUL`, `COM1`, `con.txt`, etc.).
/// 6. Truncates to `<= MAX_FILENAME_BYTES` (255 bytes) on a valid UTF-8 boundary.
/// 7. Falls back to [`FALLBACK_FILENAME`] (`tep-khong-ten`) if empty.
#[must_use]
pub fn sanitize_filename(raw: &str) -> String {
    // 1. Extract final component across both POSIX and Windows separators.
    let last_segment = raw
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("");

    // 2. Strip control chars, NUL, and Windows-forbidden chars.
    let mut cleaned: String = last_segment
        .chars()
        .filter(|&c| {
            !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\')
        })
        .collect();

    // 3. Trim leading whitespace and trailing dots/spaces (Windows strips trailing dots/spaces).
    cleaned = cleaned
        .trim_start()
        .trim_end_matches(['.', ' ', '\t'])
        .to_owned();

    // 4. Reject dot-only names (`.` / `..`).
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '.') {
        return FALLBACK_FILENAME.to_owned();
    }

    // 5. Guard against Windows reserved names (e.g. `CON`, `con.txt`, `nul.tar.gz`).
    let stem = cleaned.split('.').next().unwrap_or("");
    if WINDOWS_RESERVED
        .iter()
        .any(|&res| stem.eq_ignore_ascii_case(res))
    {
        cleaned.insert(0, '_');
    }

    // 6. Enforce <= MAX_FILENAME_BYTES on a valid UTF-8 char boundary.
    if cleaned.len() > MAX_FILENAME_BYTES {
        cleaned = truncate_utf8_preserving_ext(&cleaned, MAX_FILENAME_BYTES);
    }

    // Re-trim trailing dots/spaces after truncation just in case.
    let final_name = cleaned.trim_end_matches(['.', ' ', '\t']).to_owned();
    if final_name.is_empty() {
        FALLBACK_FILENAME.to_owned()
    } else {
        final_name
    }
}

fn truncate_utf8_preserving_ext(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }
    if let Some(dot_idx) = name.rfind('.') {
        let ext = &name[dot_idx..];
        // Only preserve short, reasonable extensions (<= 32 bytes)
        if ext.len() > 1 && ext.len() <= 32 && ext.len() < max_bytes {
            let stem_budget = max_bytes - ext.len();
            let stem = truncate_utf8(&name[..dot_idx], stem_budget);
            if !stem.is_empty() {
                return format!("{stem}{ext}");
            }
        }
    }
    truncate_utf8(name, max_bytes).to_owned()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Returns the deterministic `.part` path for an in-progress incoming transfer inside
/// `download_dir` (same filesystem so final `rename` is atomic, SPEC §8.6).
pub fn part_file_path(download_dir: &Path, transfer_id: &TransferId) -> Result<PathBuf, FileError> {
    std::fs::create_dir_all(download_dir)?;
    let canon_dir = std::fs::canonicalize(download_dir)?;
    let name = format!(".rustp2p-{}.part", to_hex(transfer_id));
    let candidate = canon_dir.join(name);
    if candidate.parent() != Some(canon_dir.as_path()) {
        return Err(FileError::UnsafePath);
    }
    Ok(candidate)
}

/// Resolves a collision-free, canonicalized destination path strictly inside `download_dir`
/// (SPEC §8.4, §9.5). If `name` already exists, appends ` (1)`, ` (2)`, etc. before the extension.
pub fn resolve_safe_destination(
    download_dir: &Path,
    raw_file_name: &str,
) -> Result<PathBuf, FileError> {
    std::fs::create_dir_all(download_dir)?;
    let canon_dir = std::fs::canonicalize(download_dir)?;
    let sanitized = sanitize_filename(raw_file_name);

    let candidate = canon_dir.join(&sanitized);
    if candidate.parent() != Some(canon_dir.as_path()) {
        return Err(FileError::UnsafePath);
    }
    if !candidate.exists() {
        return Ok(candidate);
    }

    let (stem, ext) = split_stem_ext(&sanitized);
    for counter in 1u32..=10_000 {
        let suffix = format!(" ({counter})");
        let budget = MAX_FILENAME_BYTES.saturating_sub(suffix.len() + ext.len());
        let trimmed_stem = truncate_utf8(stem, budget);
        let alt_name = format!("{trimmed_stem}{suffix}{ext}");
        let alt_path = canon_dir.join(&alt_name);
        if alt_path.parent() != Some(canon_dir.as_path()) {
            return Err(FileError::UnsafePath);
        }
        if !alt_path.exists() {
            return Ok(alt_path);
        }
    }

    Err(FileError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "too many filename collisions in download directory",
    )))
}

/// Sanitizes and validates a POSIX-normalized relative path from a folder transfer (SPEC §19.1).
///
/// Rejects empty paths, paths exceeding `MAX_RELATIVE_PATH_BYTES`, paths deeper than
/// `MAX_FOLDER_DEPTH`, drive prefixes, `.` / `..` traversal segments, and sanitizes every
/// remaining segment via [`sanitize_filename`].
pub fn sanitize_relative_path(raw: &str) -> Result<Vec<String>, FileError> {
    if raw.is_empty() || raw.len() > MAX_RELATIVE_PATH_BYTES {
        return Err(FileError::UnsafePath);
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(FileError::UnsafePath);
    }

    let mut segments = Vec::new();
    for raw_seg in raw.split(['/', '\\']) {
        if raw_seg.is_empty() || raw_seg == "." || raw_seg == ".." {
            return Err(FileError::UnsafePath);
        }
        // Reject Windows drive prefixes like `C:` or UNC-like segments.
        if raw_seg.contains(':') {
            return Err(FileError::UnsafePath);
        }
        segments.push(sanitize_filename(raw_seg));
        if segments.len() > MAX_FOLDER_DEPTH {
            return Err(FileError::UnsafePath);
        }
    }

    if segments.is_empty() {
        return Err(FileError::UnsafePath);
    }
    Ok(segments)
}

/// Resolves a collision-free, canonicalized destination path for a relative path strictly
/// inside `download_dir` (SPEC §19.1), creating sanitized subdirectories as needed.
pub fn resolve_safe_relative_destination(
    download_dir: &Path,
    raw_relative_path: &str,
) -> Result<PathBuf, FileError> {
    std::fs::create_dir_all(download_dir)?;
    let canon_root = std::fs::canonicalize(download_dir)?;

    let segments = sanitize_relative_path(raw_relative_path)?;
    let Some((leaf, dirs)) = segments.split_last() else {
        return Err(FileError::UnsafePath);
    };

    let mut target_dir = canon_root.clone();
    for dir_seg in dirs {
        target_dir.push(dir_seg);
    }
    std::fs::create_dir_all(&target_dir)?;
    let canon_target_dir = std::fs::canonicalize(&target_dir)?;
    if !canon_target_dir.starts_with(&canon_root) {
        return Err(FileError::UnsafePath);
    }

    resolve_safe_destination(&canon_target_dir, leaf)
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(idx) if idx > 0 && idx < name.len() - 1 => (&name[..idx], &name[idx..]),
        _ => (name, ""),
    }
}

/// Removes orphan `.rustp2p-*.part` files inside `download_dir` older than `retention_days`
/// (SPEC §8.6). Returns the number of removed files.
pub fn cleanup_orphan_part_files(
    download_dir: &Path,
    retention_days: u32,
) -> Result<usize, FileError> {
    if !download_dir.exists() {
        return Ok(0);
    }
    let cutoff = Duration::from_secs(u64::from(retention_days).saturating_mul(86_400));
    let now = SystemTime::now();
    let mut removed = 0usize;

    for entry in std::fs::read_dir(download_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.starts_with(".rustp2p-") && name_str.ends_with(".part")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if let Ok(modified) = meta.modified()
            && let Ok(age) = now.duration_since(modified)
            && age >= cutoff
            && std::fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_malicious_and_edge_case_filenames() {
        assert_eq!(sanitize_filename("../../evil.txt"), "evil.txt");
        assert_eq!(sanitize_filename(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
        assert_eq!(sanitize_filename("con.txt"), "_con.txt");
        assert_eq!(sanitize_filename("CON"), "_CON");
        assert_eq!(sanitize_filename("NuL.tar.gz"), "_NuL.tar.gz");
        assert_eq!(sanitize_filename("COM1"), "_COM1");
        assert_eq!(sanitize_filename("a\0b\nc\r.txt"), "abc.txt");
        assert_eq!(sanitize_filename("bad<>:\"|?*.bin"), "bad.bin");
        assert_eq!(sanitize_filename("trailing...   "), "trailing");
        assert_eq!(sanitize_filename("..."), FALLBACK_FILENAME);
        assert_eq!(sanitize_filename(""), FALLBACK_FILENAME);
        assert_eq!(sanitize_filename("///"), FALLBACK_FILENAME);

        // Long multi-byte UTF-8 filename must stay <= 255 bytes on valid UTF-8 boundary
        let long_vi = format!("{}.pdf", "tiếng-việt-".repeat(40));
        let sanitized = sanitize_filename(&long_vi);
        assert!(sanitized.len() <= MAX_FILENAME_BYTES);
        assert!(sanitized.ends_with(".pdf"));
    }

    #[test]
    fn resolve_safe_destination_stays_inside_dir_and_handles_collisions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p1 = resolve_safe_destination(dir.path(), "../../report.pdf").expect("p1");
        assert_eq!(p1.file_name().and_then(|s| s.to_str()), Some("report.pdf"));
        std::fs::write(&p1, b"first").expect("write p1");

        let p2 = resolve_safe_destination(dir.path(), "report.pdf").expect("p2");
        assert_eq!(
            p2.file_name().and_then(|s| s.to_str()),
            Some("report (1).pdf")
        );
        std::fs::write(&p2, b"second").expect("write p2");

        let p3 = resolve_safe_destination(dir.path(), "report.pdf").expect("p3");
        assert_eq!(
            p3.file_name().and_then(|s| s.to_str()),
            Some("report (2).pdf")
        );
    }

    #[test]
    fn sanitize_relative_path_blocks_traversal_and_resolves_nested_paths() {
        assert!(sanitize_relative_path("").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
        assert!(sanitize_relative_path("../../evil.txt").is_err());
        assert!(sanitize_relative_path("a/../b.txt").is_err());
        assert!(sanitize_relative_path("a/./b.txt").is_err());
        assert!(sanitize_relative_path(r"C:\Windows\a.txt").is_err());

        let clean = sanitize_relative_path("project/CON/report.pdf").expect("clean");
        assert_eq!(clean, vec!["project", "_CON", "report.pdf"]);

        let dir = tempfile::tempdir().expect("tempdir");
        let dest = resolve_safe_relative_destination(dir.path(), "docs/sub/notes.txt")
            .expect("resolve nested");
        let canon_root = std::fs::canonicalize(dir.path()).expect("canon");
        assert!(dest.starts_with(&canon_root));
        assert_eq!(dest.file_name().and_then(|s| s.to_str()), Some("notes.txt"));
        assert!(dest.parent().expect("parent").ends_with("sub"));
    }
}
