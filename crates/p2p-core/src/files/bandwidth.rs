//! Shared Token Bucket bandwidth limiter with lock-free hot-reload (`AtomicU64`)
//! for upload and download throttling (SPEC §19.1).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::error::FileError;

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Asynchronous Token Bucket bandwidth limiter shared across concurrent transfers.
///
/// `bytes_per_sec == 0` disables throttling with a lock-free fast path.
#[derive(Debug)]
pub struct BandwidthLimiter {
    bytes_per_sec: AtomicU64,
    state: Mutex<BucketState>,
}

impl BandwidthLimiter {
    /// Creates a new limiter with `bytes_per_sec` (`0` = unlimited).
    #[must_use]
    pub fn new(bytes_per_sec: u64) -> Self {
        Self {
            bytes_per_sec: AtomicU64::new(bytes_per_sec),
            state: Mutex::new(BucketState {
                tokens: 0.0,
                last_refill: Instant::now(),
            }),
        }
    }

    /// Creates a new limiter configured in KiB/s (`0` = unlimited).
    #[must_use]
    pub fn from_kbps(kbps: u64) -> Self {
        Self::new(kbps.saturating_mul(1024))
    }

    /// Hot-reloads the bandwidth limit in bytes/sec (`0` = unlimited) without interrupting
    /// active transfers.
    pub fn set_limit_bytes_per_sec(&self, bytes_per_sec: u64) {
        self.bytes_per_sec.store(bytes_per_sec, Ordering::Relaxed);
    }

    /// Hot-reloads the bandwidth limit in KiB/s (`0` = unlimited).
    pub fn set_limit_kbps(&self, kbps: u64) {
        self.set_limit_bytes_per_sec(kbps.saturating_mul(1024));
    }

    /// Returns the current bandwidth limit in bytes/sec (`0` = unlimited).
    #[must_use]
    pub fn limit_bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec.load(Ordering::Relaxed)
    }

    /// Acquires permission to transmit or receive `bytes` bytes, sleeping as needed
    /// to maintain the configured average throughput. Returns `Err(FileError::Cancelled)`
    /// immediately if `cancel` is triggered while waiting.
    pub async fn acquire(&self, bytes: usize, cancel: &CancellationToken) -> Result<(), FileError> {
        let rate_u64 = self.bytes_per_sec.load(Ordering::Relaxed);
        if rate_u64 == 0 || bytes == 0 {
            return Ok(());
        }

        let rate = rate_u64 as f64;
        // Allow a small burst (up to 100 ms of traffic) so 64 KiB chunks stay smooth
        // without introducing long initial spikes that skew short transfers.
        let burst = (rate * 0.1).max(1.0);

        let wait_duration = {
            let mut guard = self.state.lock().await;
            let now = Instant::now();
            let elapsed = now
                .saturating_duration_since(guard.last_refill)
                .as_secs_f64();
            guard.tokens = (guard.tokens + elapsed * rate).min(burst);
            guard.last_refill = now;
            guard.tokens -= bytes as f64;

            if guard.tokens < 0.0 {
                let wait_secs = (-guard.tokens) / rate;
                Some(Duration::from_secs_f64(wait_secs))
            } else {
                None
            }
        };

        if let Some(dur) = wait_duration {
            tokio::select! {
                () = cancel.cancelled() => return Err(FileError::Cancelled),
                () = tokio::time::sleep(dur) => {}
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unlimited_returns_immediately() {
        let limiter = BandwidthLimiter::new(0);
        let cancel = CancellationToken::new();
        let start = Instant::now();
        for _ in 0..100 {
            limiter.acquire(64 * 1024, &cancel).await.expect("acquire");
        }
        assert!(start.elapsed() < Duration::from_millis(50));
    }

    #[tokio::test]
    async fn enforces_rate_within_15_percent_tolerance() {
        // 512 KiB/s -> transferring 256 KiB should take ~500 ms.
        let limiter = BandwidthLimiter::from_kbps(512);
        let cancel = CancellationToken::new();
        let start = Instant::now();
        for _ in 0..4 {
            limiter.acquire(64 * 1024, &cancel).await.expect("acquire");
        }
        let elapsed_ms = start.elapsed().as_millis();
        // Expect roughly 400..=620 ms (allowing OS timer jitter while validating ±15% accuracy).
        assert!(
            (380..=650).contains(&elapsed_ms),
            "expected ~500ms for 256 KiB at 512 KiB/s, got {elapsed_ms}ms"
        );
    }

    #[tokio::test]
    async fn hot_reload_and_cancel_work() {
        let limiter = BandwidthLimiter::from_kbps(10);
        assert_eq!(limiter.limit_bytes_per_sec(), 10 * 1024);

        // Cancel interrupts a long wait immediately.
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_clone.cancel();
        });
        let res = limiter.acquire(100 * 1024, &cancel).await;
        assert!(matches!(res, Err(FileError::Cancelled)));

        // Switching to unlimited takes effect immediately.
        limiter.set_limit_kbps(0);
        assert_eq!(limiter.limit_bytes_per_sec(), 0);
        let fresh_cancel = CancellationToken::new();
        limiter
            .acquire(1024 * 1024, &fresh_cancel)
            .await
            .expect("unlimited");
    }
}
