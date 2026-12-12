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

/// Formats a Unix millisecond timestamp as `HH:MM` (local timezone on `wasm32`, UTC on native).
#[must_use]
pub fn format_time_hhmm(unix_ms: u64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(unix_ms as f64));
        format!("{:02}:{:02}", date.get_hours(), date.get_minutes())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let secs = unix_ms / 1000;
        let hours = (secs / 3600) % 24;
        let mins = (secs / 60) % 60;
        format!("{hours:02}:{mins:02}")
    }
}

/// Formats a Unix millisecond timestamp as `YYYY-MM-DD` for chat day separators.
#[must_use]
pub fn format_day_label(unix_ms: u64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(unix_ms as f64));
        format!(
            "{:04}-{:02}-{:02}",
            date.get_full_year(),
            date.get_month() + 1,
            date.get_date()
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let days = (unix_ms / 86_400_000) as i64;
        // Howard Hinnant's civil-from-days algorithm (UTC).
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(m <= 2);
        format!("{year:04}-{m:02}-{d:02}")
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
        assert_eq!(format_time_hhmm(0), "00:00");
        assert_eq!(format_day_label(0), "1970-01-01");
    }
}
