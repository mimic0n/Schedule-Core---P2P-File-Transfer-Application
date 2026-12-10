//! Pure display formatting helpers for sizes, transfer speeds, ETA, and avatars.

/// Formats a byte count into human-readable binary units (`B`, `KiB`, `MiB`, `GiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats transfer speed in bytes/sec (e.g. `42.5 MiB/s`).
#[must_use]
pub fn format_speed(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "0 B/s".to_owned();
    }
    format!("{}/s", format_bytes(bytes_per_sec.round() as u64))
}

/// Formats remaining ETA seconds into `mm:ss` or `hh:mm:ss`.
#[must_use]
pub fn format_eta(eta_secs: Option<u64>) -> String {
    let Some(secs) = eta_secs else {
        return "--:--".to_owned();
    };
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{rem:02}")
    } else {
        format!("{mins:02}:{rem:02}")
    }
}

/// Computes integer completion percentage `[0, 100]`.
#[must_use]
pub fn progress_percent(bytes_done: u64, total_bytes: u64) -> u8 {
    if total_bytes == 0 {
        return 100;
    }
    let pct = bytes_done.min(total_bytes).saturating_mul(100) / total_bytes;
    u8::try_from(pct.min(100)).unwrap_or(100)
}

/// Extracts up to 2 uppercase initials from a contact display name for avatar badges.
#[must_use]
pub fn peer_initials(display_name: &str) -> String {
    let mut chars = display_name
        .split_whitespace()
        .filter_map(|w| w.chars().next());
    match (chars.next(), chars.next()) {
        (Some(a), Some(b)) => format!("{}{}", a.to_uppercase(), b.to_uppercase()),
        (Some(a), None) => a.to_uppercase().to_string(),
        _ => "?".to_owned(),
    }
}

/// Returns a short 8-character prefix of a hex peer ID for compact display.
#[must_use]
pub fn short_hex_id(hex: &str) -> &str {
    let end = hex.len().min(8);
    if hex.is_char_boundary(end) {
        &hex[..end]
    } else {
        hex
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_speed_and_eta() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");

        assert_eq!(format_speed(0.0), "0 B/s");
        assert_eq!(format_speed(1024.0 * 1024.0), "1.00 MiB/s");

        assert_eq!(format_eta(None), "--:--");
        assert_eq!(format_eta(Some(65)), "01:05");
        assert_eq!(format_eta(Some(3661)), "01:01:01");
    }

    #[test]
    fn computes_percent_and_initials() {
        assert_eq!(progress_percent(0, 100), 0);
        assert_eq!(progress_percent(50, 100), 50);
        assert_eq!(progress_percent(200, 100), 100);
        assert_eq!(progress_percent(0, 0), 100);

        assert_eq!(peer_initials("Alice Nguyen"), "AN");
        assert_eq!(peer_initials("Bob"), "B");
        assert_eq!(peer_initials("   "), "?");
        assert_eq!(short_hex_id("deadbeef12345678"), "deadbeef");
    }
}
