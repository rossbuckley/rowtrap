//! Process-wide production operations state shared by every session:
//! live fail-open passthrough kill-switch, graceful drain bookkeeping and the
//! automatic per-template rewrite circuit breaker.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

/// Consecutive unexpected batch-rewrite failures after which a template is quarantined.
pub const DEFAULT_QUARANTINE_THRESHOLD: u32 = 3;

pub struct ControlPlane {
    passthrough: AtomicBool,
    draining: AtomicBool,
    inflight_turns: AtomicU64,
    passthrough_toggles_total: AtomicU64,
    drain_rejected_total: AtomicU64,
    quarantine_threshold: u32,
    failures_present: AtomicBool,
    consecutive_failures: Mutex<HashMap<u64, u32>>,
    quarantined_count: AtomicU64,
    quarantined: RwLock<HashSet<u64>>,
}

impl Default for ControlPlane {
    fn default() -> Self {
        Self::new(DEFAULT_QUARANTINE_THRESHOLD)
    }
}

impl ControlPlane {
    pub fn new(quarantine_threshold: u32) -> Self {
        Self {
            passthrough: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            inflight_turns: AtomicU64::new(0),
            passthrough_toggles_total: AtomicU64::new(0),
            drain_rejected_total: AtomicU64::new(0),
            quarantine_threshold: quarantine_threshold.max(1),
            failures_present: AtomicBool::new(false),
            consecutive_failures: Mutex::new(HashMap::new()),
            quarantined_count: AtomicU64::new(0),
            quarantined: RwLock::new(HashSet::new()),
        }
    }

    // ---------------------------------------------------------------------
    // Live fail-open passthrough kill-switch
    // ---------------------------------------------------------------------

    #[inline]
    pub fn passthrough(&self) -> bool {
        self.passthrough.load(Ordering::Relaxed)
    }

    /// Sets the global passthrough flag; returns the previous value.
    pub fn set_passthrough(&self, enabled: bool) -> bool {
        let prev = self.passthrough.swap(enabled, Ordering::SeqCst);
        if prev != enabled {
            self.passthrough_toggles_total
                .fetch_add(1, Ordering::Relaxed);
        }
        prev
    }

    /// Flips the global passthrough flag (used by `SIGUSR1`); returns the new value.
    pub fn toggle_passthrough(&self) -> bool {
        let new_val = !self.passthrough.fetch_xor(true, Ordering::SeqCst);
        self.passthrough_toggles_total
            .fetch_add(1, Ordering::Relaxed);
        new_val
    }

    pub fn passthrough_toggles_total(&self) -> u64 {
        self.passthrough_toggles_total.load(Ordering::Relaxed)
    }

    // ---------------------------------------------------------------------
    // Graceful drain
    // ---------------------------------------------------------------------

    #[inline]
    pub fn draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    #[inline]
    pub fn inflight_turns(&self) -> u64 {
        self.inflight_turns.load(Ordering::Acquire)
    }

    #[inline]
    pub fn turn_started(&self) -> InflightTurnGuard<'_> {
        self.inflight_turns.fetch_add(1, Ordering::AcqRel);
        InflightTurnGuard { control: self }
    }

    pub fn record_drain_rejection(&self) {
        self.drain_rejected_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn drain_rejected_total(&self) -> u64 {
        self.drain_rejected_total.load(Ordering::Relaxed)
    }

    // ---------------------------------------------------------------------
    // Automatic rewrite circuit breaker
    // ---------------------------------------------------------------------

    #[inline]
    pub fn is_quarantined(&self, template_hash: u64) -> bool {
        if self.quarantined_count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        self.quarantined
            .read()
            .map(|g| g.contains(&template_hash))
            .unwrap_or(false)
    }

    /// Records an unexpected backend error for a rewritten batch of `template_hash`.
    /// Returns `true` exactly when this failure pushed the template into quarantine.
    pub fn record_template_failure(&self, template_hash: u64) -> bool {
        let reached = {
            let Ok(mut guard) = self.consecutive_failures.lock() else {
                return false;
            };
            self.failures_present.store(true, Ordering::Relaxed);
            let count = guard.entry(template_hash).or_insert(0);
            *count += 1;
            *count >= self.quarantine_threshold
        };
        if !reached {
            return false;
        }
        let Ok(mut q) = self.quarantined.write() else {
            return false;
        };
        let inserted = q.insert(template_hash);
        self.quarantined_count
            .store(q.len() as u64, Ordering::Relaxed);
        inserted
    }

    /// Resets the consecutive failure counter after a successful batch.
    #[inline]
    pub fn record_template_success(&self, template_hash: u64) {
        if !self.failures_present.load(Ordering::Relaxed) {
            return;
        }
        if let Ok(mut guard) = self.consecutive_failures.lock() {
            guard.remove(&template_hash);
            if guard.is_empty() {
                self.failures_present.store(false, Ordering::Relaxed);
            }
        }
    }

    pub fn quarantined_templates_total(&self) -> u64 {
        self.quarantined_count.load(Ordering::Relaxed)
    }

    pub fn quarantined_templates(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .quarantined
            .read()
            .map(|g| g.iter().copied().collect())
            .unwrap_or_default();
        v.sort_unstable();
        v
    }

    /// Clears every quarantined template and failure counter (operator override).
    pub fn clear_quarantine(&self) -> u64 {
        let cleared = if let Ok(mut q) = self.quarantined.write() {
            let n = q.len() as u64;
            q.clear();
            n
        } else {
            0
        };
        self.quarantined_count.store(0, Ordering::Relaxed);
        if let Ok(mut f) = self.consecutive_failures.lock() {
            f.clear();
        }
        self.failures_present.store(false, Ordering::Relaxed);
        cleared
    }
}

/// RAII marker for a frontend turn that is between its first message and `ReadyForQuery`.
pub struct InflightTurnGuard<'a> {
    control: &'a ControlPlane,
}

impl Drop for InflightTurnGuard<'_> {
    fn drop(&mut self) {
        self.control.inflight_turns.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_after_three_consecutive_failures() {
        let c = ControlPlane::default();
        assert!(!c.record_template_failure(7));
        assert!(!c.record_template_failure(7));
        assert!(!c.is_quarantined(7));
        assert!(c.record_template_failure(7));
        assert!(c.is_quarantined(7));
        assert_eq!(c.quarantined_templates_total(), 1);
        // Further failures do not double count.
        assert!(!c.record_template_failure(7));
        assert_eq!(c.quarantined_templates(), vec![7]);
        assert_eq!(c.clear_quarantine(), 1);
        assert!(!c.is_quarantined(7));
    }

    #[test]
    fn success_resets_consecutive_failures() {
        let c = ControlPlane::default();
        c.record_template_failure(9);
        c.record_template_failure(9);
        c.record_template_success(9);
        assert!(!c.record_template_failure(9));
        assert!(!c.record_template_failure(9));
        assert!(!c.is_quarantined(9));
    }

    #[test]
    fn passthrough_toggle_and_inflight_guard() {
        let c = ControlPlane::default();
        assert!(!c.passthrough());
        assert!(c.toggle_passthrough());
        assert!(c.passthrough());
        assert!(c.set_passthrough(false));
        assert_eq!(c.passthrough_toggles_total(), 2);
        {
            let _g1 = c.turn_started();
            let _g2 = c.turn_started();
            assert_eq!(c.inflight_turns(), 2);
        }
        assert_eq!(c.inflight_turns(), 0);
        c.begin_drain();
        assert!(c.draining());
    }
}
