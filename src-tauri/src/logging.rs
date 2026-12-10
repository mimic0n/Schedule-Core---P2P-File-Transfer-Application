//! Rolling file logging, sanitized diagnostic log export, and orphan `.part`
//! cleanup (SPEC §8.6, §9.4, §13).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shared::ui_types::{ErrorCode, UiError};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Maximum raw bytes read from rolling log files during diagnostic export (2 MiB).
const MAX_DIAGNOSTIC_BYTES: usize = 2 * 1024 * 1024;

/// Keeps the non-blocking log writer thread alive until application exit.
pub struct LogHandle {
    _guard: WorkerGuard,
    log_dir: PathBuf,
}

impl LogHandle {
    /// Returns the directory containing rolling log files.
    #[must_use]
    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }
}

/// Initializes daily rolling file logging in `<app_data_dir>/logs/rustp2p.log`
/// with default level `info` (overridable via `RUST_LOG`).
pub fn init_rolling_logging(app_data_dir: &Path) -> Option<LogHandle> {
    let log_dir = app_data_dir.join("logs");
    if fs::create_dir_all(&log_dir).is_err() {
        return None;
    }

    let file_appender = tracing_appender::rolling::daily(&log_dir, "rustp2p.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let file_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(non_blocking);

    let stderr_layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(file_layer)
        .with(stderr_layer)
        .try_init();

    Some(LogHandle {
        _guard: guard,
        log_dir,
    })
}

/// Redacts potentially sensitive tokens (pairing tickets, 64-hex secrets/keys,
/// and OS user home directories) from a single log line (SPEC §9.4, §13).
#[must_use]
pub fn sanitize_log_line(line: &str) -> String {
    let mut out = redact_tickets(line);
    out = redact_long_hex(&out);
    out = redact_user_home_paths(&out);
    out
}

fn redact_tickets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("rp2p1") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric())
            .count();
        if token_len >= 12 {
            out.push_str("[REDACTED_TICKET]");
        } else {
            out.push_str(&after[..token_len]);
        }
        rest = &after[token_len..];
    }
    out.push_str(rest);
    out
}

fn redact_long_hex(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            let len = i - start;
            if len >= 64 {
                out.push_str("[REDACTED_HEX]");
            } else {
                out.push_str(&input[start..i]);
            }
        } else {
            // Advance by full UTF-8 char
            if let Some(ch) = input[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    out
}

fn redact_user_home_paths(input: &str) -> String {
    let mut out = input.to_owned();
    for prefix in [r"C:\Users\", r"c:\users\", "/Users/", "/home/"] {
        while let Some(pos) = out.find(prefix) {
            let after_start = pos + prefix.len();
            let rest = &out[after_start..];
            let user_len = rest
                .find(['\\', '/', ' ', '"', '\'', '\t'])
                .unwrap_or(rest.len());
            let mut replaced = String::with_capacity(out.len());
            replaced.push_str(&out[..pos]);
            replaced.push_str("<USER_HOME>");
            replaced.push_str(&out[after_start + user_len..]);
            out = replaced;
        }
    }
    out
}

/// Exports a sanitized diagnostic log bundle from `log_dir` into `output_dir`
/// (SPEC §13) and returns the created file path.
pub fn export_diagnostic_logs(log_dir: &Path, output_dir: &Path) -> Result<PathBuf, UiError> {
    fs::create_dir_all(output_dir).map_err(|e| {
        UiError::new(
            ErrorCode::StorageError,
            format!("cannot create diagnostic output dir: {e}"),
        )
    })?;

    let mut files: Vec<PathBuf> = Vec::new();
    if log_dir.exists()
        && let Ok(entries) = fs::read_dir(log_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.starts_with("rustp2p.log")
            {
                files.push(path);
            }
        }
    }
    files.sort();

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut content = format!(
        "# RustP2P Diagnostic Log Export\n# version: {}\n# os: {} ({})\n# exported_at_unix: {}\n\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        ts,
    );

    let mut collected = String::new();
    for path in files {
        if let Ok(raw) = fs::read_to_string(&path) {
            for line in raw.lines() {
                collected.push_str(&sanitize_log_line(line));
                collected.push('\n');
            }
        }
    }

    if collected.len() > MAX_DIAGNOSTIC_BYTES {
        let mut start = collected.len() - MAX_DIAGNOSTIC_BYTES;
        while start < collected.len() && !collected.is_char_boundary(start) {
            start += 1;
        }
        content.push_str("[... truncated older log lines ...]\n");
        content.push_str(&collected[start..]);
    } else if collected.is_empty() {
        content.push_str("(no log entries recorded yet)\n");
    } else {
        content.push_str(&collected);
    }

    let out_path = output_dir.join(format!("rustp2p-diagnostics-{ts}.log"));
    fs::write(&out_path, content).map_err(|e| {
        UiError::new(
            ErrorCode::StorageError,
            format!("failed to write diagnostic log: {e}"),
        )
    })?;

    Ok(out_path)
}

/// Removes orphaned `.rustp2p-*.part` files inside `download_dir` older than
/// `retention_days` (SPEC §8.6, §13). Returns the number of files deleted.
pub fn cleanup_orphan_part_files(download_dir: &Path, retention_days: u32) -> usize {
    if retention_days == 0 || !download_dir.is_dir() {
        return 0;
    }
    let cutoff = Duration::from_secs(u64::from(retention_days).saturating_mul(86_400));
    let now = SystemTime::now();
    let mut removed = 0usize;

    let Ok(entries) = fs::read_dir(download_dir) else {
        return 0;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(name.starts_with(".rustp2p-") && name.ends_with(".part")) {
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
            && fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }

    if removed > 0 {
        tracing::info!(removed, retention_days, "cleaned up orphaned .part files");
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_log_line_redacts_tickets_hex_and_home_paths() {
        let line = r#"INFO pairing ticket=rp2p1abcdefghij1234567890 key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef path=C:\Users\Alice\Downloads\secret.zip"#;
        let clean = sanitize_log_line(line);
        assert!(!clean.contains("rp2p1abcdefghij"));
        assert!(clean.contains("[REDACTED_TICKET]"));
        assert!(!clean.contains("0123456789abcdef0123456789abcdef"));
        assert!(clean.contains("[REDACTED_HEX]"));
        assert!(!clean.contains("Alice"));
        assert!(clean.contains("<USER_HOME>"));
    }

    #[test]
    fn export_diagnostic_logs_writes_sanitized_bundle() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_dir = tmp.path().join("logs");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&log_dir).expect("mkdir logs");
        fs::write(
            log_dir.join("rustp2p.log.2026-12-10"),
            "INFO started peer=deadbeef\nWARN leaked rp2p1secretpayload1234567890 in /home/bob/file\n",
        )
        .expect("write log");

        let exported = export_diagnostic_logs(&log_dir, &out_dir).expect("export");
        assert!(exported.is_file());
        let text = fs::read_to_string(&exported).expect("read exported");
        assert!(text.contains("INFO started peer=deadbeef"));
        assert!(text.contains("[REDACTED_TICKET]"));
        assert!(text.contains("<USER_HOME>"));
        assert!(!text.contains("rp2p1secretpayload"));
        assert!(!text.contains("/home/bob"));
    }

    #[test]
    fn cleanup_orphan_part_files_ignores_non_part_and_fresh_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fresh_part = tmp.path().join(".rustp2p-00112233.part");
        let user_file = tmp.path().join("important.txt");
        fs::write(&fresh_part, b"partial").expect("write part");
        fs::write(&user_file, b"keep").expect("write user file");

        // Fresh file with 7-day retention must NOT be removed.
        assert_eq!(cleanup_orphan_part_files(tmp.path(), 7), 0);
        assert!(fresh_part.exists());
        assert!(user_file.exists());
    }
}
