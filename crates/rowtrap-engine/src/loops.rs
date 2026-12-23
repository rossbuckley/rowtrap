//! Queries that repeat with different values, without a result that the values came from.
//!
//! The N+1 check proves its case: it saw the keys in the rows of an earlier query. A loop over IDs
//! from a request, a file or a cache has no such query. It looks the same as five tests that each
//! load one record, so these loops are listed as possible ones and only fail the gate on request.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::origin::Origin;
use crate::telemetry::origin_label;

/// Different values that make a repeated query a possible loop.
pub const MIN_LOOP_VALUES: usize = 5;
/// A longer pause between two repeats means they are not one loop.
const MAX_PAUSE: Duration = Duration::from_secs(1);
/// Query shapes followed at once on one connection.
const MAX_OPEN: usize = 256;
/// Different values remembered for one loop. Later executions still count, only their values are not kept.
const MAX_VALUES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PossibleLoop {
    pub sql: String,
    /// The same query in every run, whatever its values: see [`crate::sql_shape`].
    #[serde(skip)]
    pub shape: String,
    /// Executions in the longest loop.
    pub longest: u64,
    /// How many times the loop ran.
    pub loops: u64,
    /// Executions in all of them.
    pub executions: u64,
    /// Where most of these came from, if their SQL has comments that say so.
    #[serde(serialize_with = "origin_label", skip_serializing_if = "Option::is_none")]
    pub origin: Option<Arc<Origin>>,
}

struct Open<T> {
    first: T,
    values: HashSet<u64>,
    executions: u64,
    last: Instant,
}

/// The repeated queries of one connection. `T` is whatever describes a query to the caller.
pub(crate) struct LoopTracker<T> {
    open: HashMap<Arc<str>, Open<T>>,
}

impl<T> Default for LoopTracker<T> {
    fn default() -> Self {
        Self { open: HashMap::new() }
    }
}

impl<T> LoopTracker<T> {
    /// Adds one execution. `done` gets every loop that this shows to be over.
    pub fn add(&mut self, shape: &Arc<str>, query: T, value: u64, now: Instant, mut done: impl FnMut(T, u64)) {
        if let Some(open) = self.open.get_mut(shape) {
            if now.duration_since(open.last) <= MAX_PAUSE {
                if open.values.len() < MAX_VALUES {
                    open.values.insert(value);
                }
                open.executions += 1;
                open.last = now;
                return;
            }
        } else if self.open.len() >= MAX_OPEN {
            self.close(|open| now.duration_since(open.last) > MAX_PAUSE, &mut done);
            // Still full: this many different queries within a second are not one loop's work.
            if self.open.len() >= MAX_OPEN {
                self.end_all(&mut done);
            }
        }
        let next = Open { first: query, values: HashSet::from([value]), executions: 1, last: now };
        if let Some(over) = self.open.insert(shape.clone(), next) {
            over.report(&mut done);
        }
    }

    /// Something happened that no loop contains, such as the `ROLLBACK` between two tests.
    pub fn end_all(&mut self, mut done: impl FnMut(T, u64)) {
        self.close(|_| true, &mut done);
    }

    fn close(&mut self, over: impl Fn(&Open<T>) -> bool, done: &mut impl FnMut(T, u64)) {
        for (_, open) in self.open.extract_if(|_, open| over(open)) {
            open.report(done);
        }
    }
}

impl<T> Open<T> {
    fn report(self, done: &mut impl FnMut(T, u64)) {
        if self.values.len() >= MIN_LOOP_VALUES {
            done(self.first, self.executions);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `(shape, value, milliseconds since the start)` and returns the loops found.
    fn found(queries: &[(&'static str, u64, u64)]) -> Vec<(&'static str, u64)> {
        let start = Instant::now();
        let mut out = Vec::new();
        let mut tracker = LoopTracker::default();
        for &(shape, value, ms) in queries {
            let at = start + Duration::from_millis(ms);
            tracker.add(&Arc::from(shape), shape, value, at, |q, n| out.push((q, n)));
        }
        tracker.end_all(|q, n| out.push((q, n)));
        out.sort_unstable();
        out
    }

    #[test]
    fn five_different_values_are_a_possible_loop() {
        let same = |n: u64| (0..n).map(|v| ("a", v, v)).collect::<Vec<_>>();
        assert_eq!(found(&same(4)), []);
        assert_eq!(found(&same(5)), [("a", 5)]);
        // The same value again is a repeated query, not a loop over keys.
        assert_eq!(found(&[("a", 7, 0); 50]), []);
    }

    #[test]
    fn a_pause_ends_a_loop_and_other_queries_do_not() {
        let mixed: Vec<_> = (0..6).flat_map(|v| [("a", v, v), ("b", v, v), ("c", 1, v)]).collect();
        assert_eq!(found(&mixed), [("a", 6), ("b", 6)]);
        let slow: Vec<_> = (0..20).map(|v| ("a", v, v * 1100)).collect();
        assert_eq!(found(&slow), []);
    }

    #[test]
    fn memory_is_bounded() {
        let mut tracker = LoopTracker::default();
        let now = Instant::now();
        for v in 0..100_000u64 {
            tracker.add(&Arc::from(format!("q{v}")), (), v, now, |(), _| {});
            tracker.add(&Arc::from("a"), (), v, now, |(), _| {});
        }
        assert!(tracker.open.len() <= MAX_OPEN);
        assert!(tracker.open.values().all(|o| o.values.len() <= MAX_VALUES));
    }
}
