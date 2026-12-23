//! Known problems of an existing codebase, so that `ci-gate` can fail on new ones only.
//!
//! The file lists query shapes, never counts, values, comments, times or paths: two runs of the
//! same tests write the same bytes, and a change in the test data does not change it.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use rowtrap_engine::SafetyFindings;

use crate::report::{AuditReport, ChainReport, counted};

const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    version: u32,
    pub n1_chains: Vec<ChainEntry>,
    pub unbounded_selects: Vec<SelectEntry>,
}

// Entries are sorted by their fields in this order, so related ones stay together in a diff.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainEntry {
    pub join_key: String,
    pub parent_sql: String,
    pub child_sql: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectEntry {
    pub sql: String,
    pub fingerprint: String,
}

/// SHA-256 over the kind of finding and its parts, separated by NUL.
fn fingerprint(kind: &str, parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    hash.update(kind);
    for part in parts {
        hash.update([0]);
        hash.update(part);
    }
    hash.finalize().iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

impl ChainEntry {
    fn new(join_key: &str, parent_sql: &str, child_sql: &str) -> Self {
        Self {
            fingerprint: fingerprint("n1", &[join_key, parent_sql, child_sql]),
            join_key: join_key.to_owned(),
            parent_sql: parent_sql.to_owned(),
            child_sql: child_sql.to_owned(),
        }
    }
}

impl SelectEntry {
    fn new(sql: &str) -> Self {
        Self {
            fingerprint: fingerprint("unbounded-select", &[sql]),
            sql: sql.to_owned(),
        }
    }
}

/// One entry for each parent query of the chain.
fn chain_entries(chain: &ChainReport) -> impl Iterator<Item = ChainEntry> + '_ {
    chain
        .parents
        .iter()
        .map(|p| ChainEntry::new(&p.join_key, &p.shape, &chain.child_shape))
}

impl Baseline {
    /// Everything this run found.
    pub fn from_findings(audit: &AuditReport, safety: &SafetyFindings) -> Self {
        let mut n1_chains: Vec<ChainEntry> = audit.chains.iter().flat_map(chain_entries).collect();
        n1_chains.sort();
        n1_chains.dedup();
        let mut unbounded_selects: Vec<SelectEntry> = safety
            .unbounded_selects
            .iter()
            .map(|s| SelectEntry::new(&s.shape))
            .collect();
        unbounded_selects.sort();
        unbounded_selects.dedup();
        Self {
            version: VERSION,
            n1_chains,
            unbounded_selects,
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{} is not a valid baseline: {e}", path.display()))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let baseline: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if baseline.version != VERSION {
            return Err(format!(
                "version {} is not supported by this version of Rowtrap, which reads version {VERSION}",
                baseline.version
            ));
        }
        // What a reviewer reads in the file must be what it suppresses.
        let edited = |shown: &str| {
            format!("the entry for `{shown}` was edited by hand: its fingerprint does not match its text")
        };
        for e in &baseline.n1_chains {
            if *e != ChainEntry::new(&e.join_key, &e.parent_sql, &e.child_sql) {
                return Err(edited(&e.join_key));
            }
        }
        for e in &baseline.unbounded_selects {
            if *e != SelectEntry::new(&e.sql) {
                return Err(edited(&e.sql));
            }
        }
        Ok(baseline)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        Ok(serde_json::to_string_pretty(self)? + "\n")
    }

    /// Marks the known chains, takes the known `SELECT`s out of the findings, and says what is left.
    ///
    /// `complete` is false if the tests failed or never reached the tap: then an entry that did not
    /// fire says nothing.
    pub fn suppress(
        &self,
        audit: &mut AuditReport,
        safety: &mut SafetyFindings,
        max_unbounded_rows: u64,
        complete: bool,
    ) -> Suppressed {
        let known: HashSet<&str> = self
            .n1_chains
            .iter()
            .map(|e| e.fingerprint.as_str())
            .chain(self.unbounded_selects.iter().map(|e| e.fingerprint.as_str()))
            .collect();
        let mut seen = HashSet::new();
        let mut result = Suppressed::default();

        for chain in &mut audit.chains {
            let entries: Vec<ChainEntry> = chain_entries(chain).collect();
            let mut new = Vec::new();
            for (parent, entry) in chain.parents.iter().zip(&entries) {
                if !known.contains(entry.fingerprint.as_str()) {
                    new.push(parent.clone());
                }
            }
            seen.extend(entries.into_iter().map(|e| e.fingerprint));
            if new.is_empty() && !chain.parents.is_empty() {
                chain.baselined = true;
                result.suppressed_n1_chains += 1;
            } else if !new.is_empty() {
                // Report the parents that are new, not the known one they share a chain with.
                chain.show_parents(new);
            }
            if !chain.baselined {
                result.new_n1_chains += chain.new_findings();
            }
        }

        let listed = safety.unbounded_selects.len() as u64;
        safety.unbounded_selects.retain(|s| {
            let entry = SelectEntry::new(&s.shape);
            let is_new = !known.contains(entry.fingerprint.as_str());
            seen.insert(entry.fingerprint);
            is_new
        });
        // Findings beyond the listing limit cannot be compared, so they stay in the total and count
        // as new.
        let suppressed = listed - safety.unbounded_selects.len() as u64;
        safety.unbounded_selects_total = safety.unbounded_selects_total.saturating_sub(suppressed);
        result.suppressed_unbounded_selects = suppressed;
        result.new_unbounded_selects = safety.unbounded_selects_total;

        if complete {
            let gone = |fingerprint: &String| !seen.contains(fingerprint);
            result.stale_n1_chains = self.n1_chains.iter().filter(|e| gone(&e.fingerprint)).cloned().collect();
            if max_unbounded_rows > 0 {
                result.stale_unbounded_selects = self
                    .unbounded_selects
                    .iter()
                    .filter(|e| gone(&e.fingerprint))
                    .cloned()
                    .collect();
            }
        }
        result
    }
}

/// How the findings of a run compare with a baseline.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Suppressed {
    pub new_n1_chains: u64,
    pub new_unbounded_selects: u64,
    pub suppressed_n1_chains: u64,
    pub suppressed_unbounded_selects: u64,
    /// Entries that did not fire: fixed, or not covered by this run.
    pub stale_n1_chains: Vec<ChainEntry>,
    pub stale_unbounded_selects: Vec<SelectEntry>,
}

/// The baseline section of a gate report.
#[derive(Debug, Clone, Serialize)]
pub struct BaselineReport {
    pub path: String,
    /// `--write-baseline`: this run recorded its findings instead of checking them.
    pub writing: bool,
    /// The file was written: the tests passed and every finding could be recorded.
    pub written: bool,
    #[serde(flatten)]
    pub result: Suppressed,
}

impl BaselineReport {
    pub fn stale(&self) -> usize {
        self.result.stale_n1_chains.len() + self.result.stale_unbounded_selects.len()
    }

    /// New and suppressed findings in one line.
    pub fn summary(&self) -> String {
        let r = &self.result;
        let known = format!(
            "{} and {}",
            counted(r.suppressed_n1_chains, "N+1 chain"),
            counted(r.suppressed_unbounded_selects, "unbounded SELECT")
        );
        if self.written {
            return format!(
                "{known} recorded in {}. Commit the file and use it with --baseline (action input: baseline).",
                self.path
            );
        }
        if self.writing {
            return format!("{} was not written, because this run did not pass.", self.path);
        }
        format!(
            "New findings: {}. Suppressed by {}: {} ({known}).",
            r.new_n1_chains + r.new_unbounded_selects,
            self.path,
            r.suppressed_n1_chains + r.suppressed_unbounded_selects,
        )
    }

    /// Set if some entries did not fire.
    pub fn stale_note(&self) -> Option<String> {
        let n = self.stale() as u64;
        (n > 0).then(|| {
            format!(
                "{} did not fire in this run. If you fixed the problem, run --write-baseline again, so that it cannot come back unnoticed. If this run skipped some tests, there is nothing to do.",
                if n == 1 { "1 baseline entry".to_owned() } else { format!("{n} baseline entries") }
            )
        })
    }

    /// One line for each entry that did not fire.
    pub fn stale_lines(&self) -> Vec<String> {
        let chains = self
            .result
            .stale_n1_chains
            .iter()
            .map(|e| format!("N+1 {}: {}", e.join_key, e.child_sql));
        let selects = self
            .result
            .stale_unbounded_selects
            .iter()
            .map(|e| format!("unbounded SELECT: {}", e.sql));
        chains.chain(selects).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{ParentQuery, tests::{sample_audit, sample_chain}};
    use rowtrap_engine::UnboundedSelect;

    fn chain(parents: &[&str]) -> ChainReport {
        let mut chain = sample_chain();
        chain.parents = parents
            .iter()
            .map(|table| ParentQuery {
                join_key: format!("{table}.id -> order_items.order_id"),
                table: (*table).to_owned(),
                sql: format!("SELECT id FROM {table}"),
                shape: format!("select id from {table}"),
            })
            .collect();
        chain
    }

    fn selects(shapes: &[&str]) -> SafetyFindings {
        SafetyFindings {
            unbounded_selects: shapes
                .iter()
                .map(|shape| UnboundedSelect {
                    sql: shape.to_uppercase(),
                    shape: (*shape).to_owned(),
                    // Any number will do: rows are not part of an entry.
                    max_rows: shape.len() as u64,
                    executions: 1,
                    origin: None,
                })
                .collect(),
            unbounded_selects_total: shapes.len() as u64,
            ..SafetyFindings::default()
        }
    }

    #[test]
    fn fingerprints_are_stable_across_releases() {
        // Committed files depend on these values: a change needs a new VERSION.
        assert_eq!(
            ChainEntry::new("a.id -> b.a_id", "select id from a", "select x from b where a_id = ?").fingerprint,
            "b8ff6a44c6cc949e4f196f9ccab83a7de917da9b8316b83f8242308e032e523b"
        );
        assert_eq!(SelectEntry::new("select id from a").fingerprint, "66a501d730dd2f563c4db049410910c15f5db19f8eefd2258c207c6b10d89547");
        // The parts cannot run into each other, and the two kinds never match.
        assert_ne!(fingerprint("n1", &["ab", "c"]), fingerprint("n1", &["a", "bc"]));
        assert_ne!(fingerprint("n1", &["a"]), fingerprint("unbounded-select", &["a"]));
    }

    #[test]
    fn file_is_sorted_deduplicated_and_reads_back() {
        let audit = sample_audit(vec![chain(&["orders", "carts"]), chain(&["orders"])]);
        let written = Baseline::from_findings(&audit, &selects(&["select z", "select a", "select z"]));
        let keys: Vec<&str> = written.n1_chains.iter().map(|e| e.join_key.as_str()).collect();
        assert_eq!(keys, ["carts.id -> order_items.order_id", "orders.id -> order_items.order_id"]);
        assert_eq!(written.unbounded_selects.len(), 2);
        assert_eq!(written.unbounded_selects[0].sql, "select a");

        let reversed = sample_audit(vec![chain(&["orders"]), chain(&["carts", "orders"])]);
        let again = Baseline::from_findings(&reversed, &selects(&["select a", "select z"]));
        assert_eq!(written.to_json().unwrap(), again.to_json().unwrap());
        assert_eq!(Baseline::parse(&written.to_json().unwrap()).unwrap(), written);
    }

    #[test]
    fn broken_files_are_refused() {
        let good = Baseline::from_findings(&sample_audit(vec![chain(&["orders"])]), &selects(&["select a"]))
            .to_json()
            .unwrap();
        for (text, why) in [
            (String::new(), "EOF"),
            ("{}".to_owned(), "missing field"),
            ("[1, [], []] x".to_owned(), "trailing"),
            (good.replace("\"version\": 1", "\"version\": 2"), "version 2 is not supported"),
            (good.replace("\"version\"", "\"note\": 1, \"version\""), "unknown field"),
            (good.replace("from orders", "from harmless"), "edited by hand"),
            (good.replace("select a", "select b"), "edited by hand"),
        ] {
            let error = Baseline::parse(&text).unwrap_err();
            assert!(error.contains(why), "{why}: {error}");
        }
        assert!(Baseline::load(Path::new("/no/such/file")).unwrap_err().contains("cannot read"));
    }

    #[test]
    fn only_new_parents_of_a_shared_chain_are_reported() {
        let known = Baseline::from_findings(&sample_audit(vec![chain(&["orders"])]), &selects(&[]));
        let mut audit = sample_audit(vec![chain(&["carts", "orders", "wishes"]), chain(&["orders"])]);
        let result = known.suppress(&mut audit, &mut selects(&[]), 1000, true);
        assert_eq!((result.new_n1_chains, result.suppressed_n1_chains), (2, 1));
        let shared = &audit.chains[0];
        assert_eq!(shared.join_key, "carts.id -> order_items.order_id");
        assert_eq!(shared.more_new_parents, ["SELECT id FROM wishes"]);
        assert!(!shared.baselined && audit.chains[1].baselined);
        assert!(result.stale_n1_chains.is_empty());
    }

    #[test]
    fn findings_beyond_the_listing_limit_count_as_new() {
        let mut safety = selects(&["select a", "select b"]);
        safety.unbounded_selects_total = 3;
        let mut audit = sample_audit(vec![]);
        let result = Baseline::from_findings(&audit, &safety).suppress(&mut audit, &mut safety, 1000, true);
        assert!(safety.unbounded_selects.is_empty());
        assert_eq!((safety.unbounded_selects_total, result.new_unbounded_selects), (1, 1));
    }

    #[test]
    fn an_incomplete_run_or_a_check_that_is_off_has_no_stale_entries() {
        let known = Baseline::from_findings(&sample_audit(vec![chain(&["orders"])]), &selects(&["select a"]));
        let stale = |max_rows, complete| {
            let r = known.suppress(&mut sample_audit(vec![]), &mut selects(&[]), max_rows, complete);
            (r.stale_n1_chains.len(), r.stale_unbounded_selects.len())
        };
        assert_eq!(stale(1000, true), (1, 1));
        assert_eq!(stale(0, true), (1, 0));
        assert_eq!(stale(1000, false), (0, 0));
    }
}
