//! What N+1 chains cost: their share of the queries, and of the time spent waiting for PostgreSQL.
//!
//! Nothing here decides whether a build passes, and none of it is written to a baseline.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Chains listed in the terminal, most DB time first. A line below says how many more there are, and
/// the headline, the job summary and the JSON report count all of them.
const MAX_LISTED: usize = 5;

/// Says what the times are, below every table that has them.
pub const DB_TIME_NOTE: &str =
    "DB time is the round trip of each query, measured on the wire and added up over all connections.";

/// The child queries of one chain.
#[derive(Debug, Clone, Copy)]
pub struct ChainCost<'a> {
    pub join_key: &'a str,
    pub origin: Option<&'a str>,
    pub queries: u64,
    /// Queries that batching or eager loading would save.
    pub avoidable: u64,
    pub db_time_ms: f64,
    /// All lookups with this child query, in this chain or another: a hash of the query, their number
    /// and their time.
    pub all_lookups: (u64, u64, f64),
}

/// The whole run.
#[derive(Debug, Clone, Copy)]
pub struct RunCost {
    pub queries: u64,
    pub db_time_ms: f64,
}

/// `part` as a percentage of `whole`, never above 100.
pub fn share(part: f64, whole: f64) -> f64 {
    if whole > 0.0 { (part / whole * 100.0).clamp(0.0, 100.0) } else { 0.0 }
}

pub fn ns_to_ms(ns: u64) -> f64 {
    ns as f64 / 1e6
}

/// What several chains cost together.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Total {
    pub queries: u64,
    pub db_time_ms: f64,
    /// Some queries are in more than one of the chains. They count once here.
    pub overlap: bool,
}

/// Adds up chains without counting any query twice.
pub fn total(chains: &[ChainCost<'_>]) -> Total {
    let mut children: BTreeMap<u64, (u64, f64, (u64, f64))> = BTreeMap::new();
    for c in chains {
        let (hash, queries, ms) = c.all_lookups;
        let child = children.entry(hash).or_insert((0, 0.0, (queries, ms)));
        child.0 += c.queries;
        child.1 += c.db_time_ms;
    }
    let mut sum = Total { queries: 0, db_time_ms: 0.0, overlap: false };
    for (queries, ms, (all_queries, all_ms)) in children.into_values() {
        let overlap = queries > all_queries;
        sum.overlap |= overlap;
        sum.queries += queries.min(all_queries);
        sum.db_time_ms += if overlap { ms.min(all_ms) } else { ms };
    }
    sum
}

/// Set if the rows of the table add up to more than the headline.
pub fn overlap_note(chains: &[ChainCost<'_>]) -> Option<&'static str> {
    total(chains).overlap.then_some(
        "Some queries fit more than one chain. The table counts them in each, the headline once.",
    )
}

/// The headline: `2 N+1 chains took 95.2% of all queries and 91.0% of the DB time`.
pub fn headline(chains: &[ChainCost<'_>], run: RunCost) -> String {
    let sum = total(chains);
    format!(
        "{} N+1 chain{} took {:.1}% of all queries and {:.1}% of the DB time",
        chains.len(),
        if chains.len() == 1 { "" } else { "s" },
        share(sum.queries as f64, run.queries as f64),
        share(sum.db_time_ms, run.db_time_ms),
    )
}

/// The table for the terminal, or nothing if there are no chains.
pub fn render_waste_summary(chains: &[ChainCost<'_>], run: RunCost) -> String {
    let mut out = String::new();
    if chains.is_empty() {
        return out;
    }
    let _ = writeln!(out, "Waste summary: {}", headline(chains, run));
    let _ = writeln!(
        out,
        "{:>12}{:>8}{:>9}{:>8}{:>11}   Chain",
        "DB time", "share", "queries", "share", "avoidable"
    );
    for c in chains.iter().take(MAX_LISTED) {
        let _ = writeln!(
            out,
            "{:>9.1} ms{:>7.1}%{:>9}{:>7.1}%{:>11}   {}",
            c.db_time_ms,
            share(c.db_time_ms, run.db_time_ms),
            c.queries,
            share(c.queries as f64, run.queries as f64),
            c.avoidable,
            c.join_key,
        );
        if let Some(origin) = c.origin {
            let _ = writeln!(out, "{:51}called from {origin}", "");
        }
    }
    if chains.len() > MAX_LISTED {
        let _ = writeln!(out, "  ... and {} more", chains.len() - MAX_LISTED);
    }
    if let Some(note) = overlap_note(chains) {
        let _ = writeln!(out, "  {note}");
    }
    let _ = writeln!(
        out,
        "  Whole run: {} queries, {:.1} ms DB time. {DB_TIME_NOTE}",
        run.queries, run.db_time_ms
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: RunCost = RunCost { queries: 40, db_time_ms: 50.0 };

    fn chain<'a>(origin: Option<&'a str>, db_time_ms: f64) -> ChainCost<'a> {
        ChainCost { join_key: "a.id -> b.a_id", origin, queries: 10, avoidable: 8, db_time_ms, all_lookups: (1, 1000, 1000.0) }
    }

    #[test]
    fn shares_are_percentages_of_the_run() {
        assert_eq!(share(10.0, 40.0), 25.0);
        assert_eq!((share(1.0, 0.0), share(3.0, 2.0)), (0.0, 100.0));
        assert_eq!(
            headline(&[chain(None, 20.0), chain(None, 5.0)], RUN),
            "2 N+1 chains took 50.0% of all queries and 50.0% of the DB time"
        );
    }

    #[test]
    fn the_terminal_table_lines_up() {
        let text = render_waste_summary(&[chain(Some("app/a.py:4"), 20.0), chain(None, 1234.5)], RUN);
        let lines: Vec<&str> = text.lines().collect();
        let column = lines[1].find("Chain").unwrap();
        assert_eq!(lines[2].find("a.id"), Some(column), "{text}");
        assert_eq!(lines[3].find("called from app/a.py:4"), Some(column), "{text}");
        assert_eq!(lines[4].find("a.id"), Some(column), "{text}");
        assert!(lines[2].contains("40.0%") && lines[2].contains("25.0%"), "{text}");
        assert_eq!(render_waste_summary(&[], RUN), "");
    }

    #[test]
    fn a_query_in_two_chains_counts_once() {
        let mut chains = [chain(None, 20.0), chain(None, 10.0), chain(None, 5.0)];
        assert_eq!(total(&chains), Total { queries: 30, db_time_ms: 35.0, overlap: false });
        assert_eq!(overlap_note(&chains), None);
        // The first two share a child query that ran 12 times.
        chains[0].all_lookups = (7, 12, 22.0);
        chains[1].all_lookups = (7, 12, 22.0);
        assert_eq!(total(&chains), Total { queries: 22, db_time_ms: 27.0, overlap: true });
        assert!(render_waste_summary(&chains, RUN).contains("55.0% of all queries and 54.0% of the DB time"));
        assert!(render_waste_summary(&chains, RUN).contains("fit more than one chain"));
    }

    #[test]
    fn long_lists_say_so() {
        let text = render_waste_summary(&[chain(None, 1.0); 7], RUN);
        assert_eq!(text.matches("a.id -> b.a_id").count(), 5);
        assert!(text.contains("... and 2 more"));
    }
}
