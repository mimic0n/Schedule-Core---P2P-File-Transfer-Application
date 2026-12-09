//! Hybrid Logical Clock (HLC) with bounded forward drift (ADR-6, SPEC §8.2).

use serde::{Deserialize, Serialize};

use crate::limits::MAX_HLC_DRIFT_MS;

/// Hybrid Logical Clock timestamp ordered lexicographically by `(wall_ms, counter)`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Hlc {
    pub wall_ms: u64,
    pub counter: u32,
}

impl Hlc {
    /// Creates a new `Hlc` timestamp.
    #[must_use]
    pub const fn new(wall_ms: u64, counter: u32) -> Self {
        Self { wall_ms, counter }
    }
}

/// Outcome of merging a remote HLC timestamp into the local clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HlcReceiveResult {
    /// The newly advanced local HLC timestamp.
    pub local: Hlc,
    /// The (possibly clamped) remote HLC timestamp that should be stored for the received message.
    pub effective_remote: Hlc,
    /// `true` if the remote timestamp exceeded `now_ms + MAX_HLC_DRIFT_MS` and was clamped.
    pub clamped: bool,
}

/// Monotonic local HLC generator with remote drift clamping.
#[derive(Debug, Clone, Default)]
pub struct HlcClock {
    last: Hlc,
}

impl HlcClock {
    /// Initializes a clock from a previously persisted `Hlc`.
    #[must_use]
    pub const fn new(initial: Hlc) -> Self {
        Self { last: initial }
    }

    /// Returns the most recently produced `Hlc`.
    #[must_use]
    pub const fn last(&self) -> Hlc {
        self.last
    }

    /// Produces a strictly greater `Hlc` for a local send event at physical time `now_ms`.
    pub fn tick(&mut self, now_ms: u64) -> Hlc {
        let next = if now_ms > self.last.wall_ms {
            Hlc::new(now_ms, 0)
        } else {
            increment_counter(self.last)
        };
        self.last = next;
        next
    }

    /// Merges a `remote` HLC received at physical time `now_ms`, clamping forward
    /// drift beyond `MAX_HLC_DRIFT_MS` so a peer cannot pin messages into the far future.
    pub fn receive(&mut self, remote: Hlc, now_ms: u64) -> HlcReceiveResult {
        let max_allowed = now_ms.saturating_add(MAX_HLC_DRIFT_MS);
        let (effective_remote, clamped) = if remote.wall_ms > max_allowed {
            (Hlc::new(max_allowed, 0), true)
        } else {
            (remote, false)
        };

        let next = if now_ms > self.last.wall_ms && now_ms > effective_remote.wall_ms {
            Hlc::new(now_ms, 0)
        } else if self.last.wall_ms > effective_remote.wall_ms {
            increment_counter(self.last)
        } else if effective_remote.wall_ms > self.last.wall_ms {
            increment_counter(effective_remote)
        } else {
            // Equal wall_ms: advance past the larger counter.
            let max_counter = self.last.counter.max(effective_remote.counter);
            increment_counter(Hlc::new(self.last.wall_ms, max_counter))
        };

        self.last = next;
        HlcReceiveResult {
            local: next,
            effective_remote,
            clamped,
        }
    }
}

fn increment_counter(hlc: Hlc) -> Hlc {
    match hlc.counter.checked_add(1) {
        Some(c) => Hlc::new(hlc.wall_ms, c),
        None => Hlc::new(hlc.wall_ms.saturating_add(1), 0),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn tick_is_strictly_monotonic_even_when_wall_clock_goes_backwards() {
        let mut clock = HlcClock::default();
        let t1 = clock.tick(1_000);
        let t2 = clock.tick(1_000);
        let t3 = clock.tick(500);
        let t4 = clock.tick(2_000);

        assert_eq!(t1, Hlc::new(1_000, 0));
        assert_eq!(t2, Hlc::new(1_000, 1));
        assert_eq!(t3, Hlc::new(1_000, 2));
        assert_eq!(t4, Hlc::new(2_000, 0));
        assert!(t1 < t2 && t2 < t3 && t3 < t4);
    }

    #[test]
    fn receive_clamps_future_drift() {
        let mut clock = HlcClock::new(Hlc::new(1_000, 0));
        let now_ms = 1_000;
        let far_future = Hlc::new(now_ms + MAX_HLC_DRIFT_MS + 60_000, 99);

        let res = clock.receive(far_future, now_ms);
        assert!(res.clamped);
        assert_eq!(res.effective_remote, Hlc::new(now_ms + MAX_HLC_DRIFT_MS, 0));
        assert_eq!(res.local, Hlc::new(now_ms + MAX_HLC_DRIFT_MS, 1));
    }

    #[test]
    fn receive_accepts_remote_within_drift_without_clamping() {
        let mut clock = HlcClock::new(Hlc::new(1_000, 2));
        let remote = Hlc::new(1_000, 5);

        let res = clock.receive(remote, 1_000);
        assert!(!res.clamped);
        assert_eq!(res.effective_remote, remote);
        assert_eq!(res.local, Hlc::new(1_000, 6));
    }

    #[test]
    fn counter_overflow_rolls_into_wall_ms() {
        let mut clock = HlcClock::new(Hlc::new(500, u32::MAX));
        let next = clock.tick(500);
        assert_eq!(next, Hlc::new(501, 0));
    }

    proptest! {
        #[test]
        fn prop_hlc_always_strictly_increases_across_ticks_and_receives(
            ops in prop::collection::vec(
                (any::<bool>(), 0u64..10_000_000u64, 0u64..20_000_000u64, 0u32..1000u32),
                1..100
            )
        ) {
            let mut clock = HlcClock::default();
            let mut prev = Hlc::new(0, 0);
            for (is_receive, now_ms, remote_wall, remote_counter) in ops {
                let next = if is_receive {
                    let res = clock.receive(Hlc::new(remote_wall, remote_counter), now_ms);
                    prop_assert!(res.local > res.effective_remote);
                    prop_assert!(res.effective_remote.wall_ms <= now_ms.saturating_add(MAX_HLC_DRIFT_MS));
                    res.local
                } else {
                    clock.tick(now_ms)
                };
                prop_assert!(next > prev);
                prev = next;
            }
        }
    }
}
