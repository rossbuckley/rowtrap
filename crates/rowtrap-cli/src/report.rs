//! Report builders for `rowtrap audit --html-out/--json-out` and `rowtrap ci-gate`.
//!
//! Every HTML document produced here is a single self-contained file: inline CSS only, no
//! scripts, no fonts, no images and no external URLs, so it renders identically air-gapped and
//! prints cleanly.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;
use rowtrap_engine::waste::{ChainCost, DB_TIME_NOTE, RunCost, headline, overlap_note, render_waste_summary, share, total};
use rowtrap_engine::telemetry::ACROSS_CONNECTIONS_NOTE;
use rowtrap_engine::{DdlRule, DetectedChainSummary, MIN_LOOP_VALUES, MetricsSnapshot, PossibleLoop, ProxyMode, SafetyFindings, telemetry};
use rowtrap_license::{LicenseStatus, format_unix_date};

use crate::baseline::BaselineReport;
use crate::baseline_git::{BaselineFile, GitState};

/// Hours in an average month (365.25 * 24 / 12 rounded, AWS billing convention).
pub const HOURS_PER_MONTH: f64 = 730.0;

/// Explicit, overridable inputs for the savings model. Every value is printed in the report.
#[derive(Debug, Clone, Serialize)]
pub struct CostAssumptions {
    /// Client <-> database round-trip time used to project latency saved.
    pub est_rtt_ms: f64,
    /// Average Aurora storage I/O operations billed per eliminated backend query.
    pub aurora_io_per_query: f64,
    /// Aurora I/O price per 1M requests (USD).
    pub aurora_io_usd_per_million: f64,
    /// Aurora Serverless v2 ACU-seconds consumed per eliminated backend query.
    pub aurora_acu_seconds_per_query: f64,
    /// Aurora Serverless v2 price per ACU-hour (USD).
    pub aurora_acu_hour_usd: f64,
    /// Optional sustained production QPS to project monthly savings against
    /// (defaults to the QPS observed during the audit window).
    pub production_qps: Option<f64>,
}

impl Default for CostAssumptions {
    fn default() -> Self {
        Self {
            est_rtt_ms: 2.0,
            aurora_io_per_query: 1.0,
            aurora_io_usd_per_million: 0.20,
            aurora_acu_seconds_per_query: 0.0005,
            aurora_acu_hour_usd: 0.12,
            production_qps: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RdsEstimate {
    pub model: &'static str,
    pub from_instance: &'static str,
    pub to_instance: &'static str,
    pub monthly_usd: f64,
    pub annual_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuroraEstimate {
    pub model: &'static str,
    pub monthly_eliminated_queries: f64,
    pub monthly_io_usd: f64,
    pub monthly_acu_usd: f64,
    pub monthly_usd: f64,
    pub annual_usd: f64,
}

/// What child queries cost, as a part of the whole run. Information only: it differs from run to
/// run, so no policy and no baseline may depend on it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Waste {
    /// Time the queries waited for PostgreSQL.
    pub db_time_ms: f64,
    pub share_of_queries_pct: f64,
    pub share_of_db_time_pct: f64,
}

impl Waste {
    fn new(queries: u64, db_time_ms: f64, run: RunCost) -> Self {
        let round = |v: f64| (v * 1000.0).round() / 1000.0;
        Self {
            db_time_ms: round(db_time_ms),
            share_of_queries_pct: round(share(queries as f64, run.queries as f64)),
            share_of_db_time_pct: round(share(db_time_ms, run.db_time_ms)),
        }
    }
}

/// All N+1 chains of the run together, including those in a baseline. A query that is in two chains
/// counts once.
#[derive(Debug, Clone, Serialize)]
pub struct WasteReport {
    /// Time all queries of the run waited for PostgreSQL, added up over all connections.
    pub total_db_time_ms: f64,
    pub n1_queries: u64,
    /// The time and the shares of these queries.
    pub n1: Waste,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainReport {
    pub rank: usize,
    pub parent_sql: String,
    pub parent_table: String,
    pub parent_column: String,
    pub child_table: String,
    pub child_column: String,
    pub child_template_sql: String,
    pub child_sql_example: String,
    pub join_key: String,
    pub observed_child_queries: u64,
    /// Child queries Rowtrap would still issue (cold miss + batched round trips).
    pub projected_child_queries: u64,
    pub projected_batched_queries: u64,
    pub queries_eliminated: u64,
    pub amplification: f64,
    /// Not measured in proxy mode.
    #[serde(flatten)]
    pub waste: Option<Waste>,
    /// Where most of the child queries came from, if their SQL has comments that say so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The fields of that comment: file, line, controller, action, route and so on.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_tags: BTreeMap<&'static str, String>,
    /// Listed in the `--baseline` file, so it does not count.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub baselined: bool,
    /// More parent queries of this chain that are not in the baseline.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub more_new_parents: Vec<String>,
    #[serde(skip)]
    pub parents: Vec<ParentQuery>,
    #[serde(skip)]
    pub child_shape: String,
    #[serde(skip)]
    pub all_lookups: (u64, u64, f64),
}

/// A parent query of a chain, as a baseline identifies it.
#[derive(Debug, Clone)]
pub struct ParentQuery {
    pub join_key: String,
    pub table: String,
    pub sql: String,
    pub shape: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub report_version: u32,
    pub generated_at_utc: String,
    pub rowtrap_version: &'static str,
    pub mode: String,
    pub upstream: String,
    pub window_secs: f64,
    pub license_tier: String,
    pub license_summary: String,
    pub intercepted_queries: u64,
    pub actual_upstream_queries: u64,
    pub projected_queries: u64,
    pub queries_eliminated: u64,
    /// The part of `queries_eliminated` that is spread over several connections. Fixing the code saves
    /// these queries, `rowtrap proxy` does not.
    pub queries_eliminated_across_connections: u64,
    pub collapse_ratio: f64,
    pub query_reduction_pct: f64,
    pub observed_qps: f64,
    pub projected_qps: f64,
    pub latency_saved_ms: f64,
    pub n1_chains_detected: usize,
    pub fail_closed_total: u64,
    pub mvcc_write_flushes: u64,
    pub assumptions: CostAssumptions,
    pub rds_multi_az: RdsEstimate,
    pub aurora_serverless_v2: AuroraEstimate,
    /// Not measured in proxy mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waste: Option<WasteReport>,
    pub chains: Vec<ChainReport>,
}

fn rds_estimate(reduction_pct: f64) -> RdsEstimate {
    // Same instance-class downsize heuristic as the terminal ROI receipt
    // (us-east-1 on-demand Multi-AZ Graviton list prices at the time of writing).
    let (from_instance, to_instance, monthly) = if reduction_pct >= 80.0 {
        ("db.r6g.2xlarge (Multi-AZ)", "db.r6g.large (Multi-AZ)", 1432.0)
    } else if reduction_pct >= 50.0 {
        ("db.r6g.xlarge (Multi-AZ)", "db.r6g.large (Multi-AZ)", 477.0)
    } else {
        ("db.r6g.large (Multi-AZ)", "db.r6g.large (Multi-AZ, added headroom)", 0.0)
    };
    RdsEstimate {
        model: "instance-class downsize heuristic keyed on backend QPS reduction",
        from_instance,
        to_instance,
        monthly_usd: monthly,
        annual_usd: monthly * 12.0,
    }
}

fn aurora_estimate(
    eliminated: u64,
    intercepted: u64,
    window_secs: f64,
    a: &CostAssumptions,
) -> AuroraEstimate {
    let secs = window_secs.max(0.001);
    let eliminated_fraction = if intercepted > 0 {
        eliminated as f64 / intercepted as f64
    } else {
        0.0
    };
    let eliminated_qps = match a.production_qps {
        Some(qps) => qps.max(0.0) * eliminated_fraction,
        None => eliminated as f64 / secs,
    };
    let monthly_eliminated = eliminated_qps * HOURS_PER_MONTH * 3600.0;
    let monthly_io_usd =
        monthly_eliminated * a.aurora_io_per_query / 1_000_000.0 * a.aurora_io_usd_per_million;
    let monthly_acu_usd =
        monthly_eliminated * a.aurora_acu_seconds_per_query / 3600.0 * a.aurora_acu_hour_usd;
    let monthly = monthly_io_usd + monthly_acu_usd;
    AuroraEstimate {
        model: "eliminated queries/month x (I/Os per query x I/O price + ACU-seconds per query x ACU-hour price)",
        monthly_eliminated_queries: monthly_eliminated,
        monthly_io_usd,
        monthly_acu_usd,
        monthly_usd: monthly,
        annual_usd: monthly * 12.0,
    }
}

fn join_key(parent_table: &str, c: &DetectedChainSummary) -> String {
    telemetry::join_key(parent_table, &c.parent_column, &c.child_table, &c.child_column)
}

fn chain_report(rank: usize, c: &DetectedChainSummary, run: Option<RunCost>) -> ChainReport {
    ChainReport {
        rank,
        parent_sql: c.parent_sql.clone(),
        parent_table: c.parent_table.clone(),
        parent_column: c.parent_column.clone(),
        child_table: c.child_table.clone(),
        child_column: c.child_column.clone(),
        child_template_sql: c.child_template_sql.clone(),
        child_sql_example: c.child_sql_example.clone(),
        join_key: join_key(&c.parent_table, c),
        observed_child_queries: c.observed_child_queries,
        projected_child_queries: c.projected_child_queries(),
        projected_batched_queries: c.collapsed_batches,
        queries_eliminated: c.queries_eliminated,
        amplification: c.policy_amplification(),
        waste: run.map(|run| Waste::new(c.observed_child_queries, c.db_time_ms, run)),
        origin: c.origin.as_ref().map(|o| o.label().to_owned()),
        origin_tags: c.origin.as_ref().map(|o| o.tags().clone()).unwrap_or_default(),
        baselined: false,
        more_new_parents: Vec::new(),
        parents: c
            .parents
            .iter()
            .map(|p| ParentQuery {
                join_key: join_key(&p.table, c),
                table: p.table.clone(),
                sql: p.sql.clone(),
                shape: p.shape.clone(),
            })
            .collect(),
        child_shape: c.child_shape.clone(),
        all_lookups: c.all_lookups,
    }
}

impl ChainReport {
    /// Batching or eager loading this chain would save at least one round trip.
    fn is_actionable(&self) -> bool {
        self.queries_eliminated > 0 && self.amplification > 1.0
    }

    /// What this chain counts for: one, or with a baseline one for each parent query not in it.
    pub fn new_findings(&self) -> u64 {
        1 + self.more_new_parents.len() as u64
    }

    /// Reports the chain by these parent queries instead of the first one it was seen with.
    pub fn show_parents(&mut self, parents: Vec<ParentQuery>) {
        let mut parents = parents.into_iter();
        if let Some(first) = parents.next() {
            self.join_key = first.join_key;
            self.parent_table = first.table;
            self.parent_sql = first.sql;
        }
        self.more_new_parents = parents.map(|p| p.sql).collect();
    }
}

impl AuditReport {
    pub fn build(
        snap: &MetricsSnapshot,
        window_secs: f64,
        upstream: &str,
        license: &LicenseStatus,
        assumptions: &CostAssumptions,
    ) -> Self {
        let secs = window_secs.max(0.001);
        let intercepted = snap.frontend_queries_total;
        // Audit headline totals are derived from the chains listed in the same report, so the two
        // always add up.
        let eliminated = match snap.mode {
            ProxyMode::Audit => snap.chains.iter().map(|c| c.queries_eliminated).sum(),
            ProxyMode::Proxy => intercepted.saturating_sub(snap.audit_would_be_backend_queries),
        };
        let projected = intercepted.saturating_sub(eliminated);
        let collapse_ratio = if projected > 0 {
            intercepted as f64 / projected as f64
        } else {
            1.0
        };
        let query_reduction_pct = if intercepted > 0 {
            eliminated as f64 / intercepted as f64 * 100.0
        } else {
            0.0
        };
        let run = (snap.mode == ProxyMode::Audit).then_some(RunCost {
            queries: intercepted,
            db_time_ms: snap.db_time_ms,
        });
        let waste = run.map(|run| {
            let costs: Vec<ChainCost<'_>> = snap.chains.iter().map(|c| c.cost("")).collect();
            let sum = total(&costs);
            WasteReport {
                total_db_time_ms: (run.db_time_ms * 1000.0).round() / 1000.0,
                n1_queries: sum.queries,
                n1: Waste::new(sum.queries, sum.db_time_ms, run),
            }
        });
        Self {
            report_version: 1,
            generated_at_utc: format_utc_now(),
            rowtrap_version: env!("CARGO_PKG_VERSION"),
            mode: match snap.mode {
                ProxyMode::Proxy => "proxy".to_owned(),
                ProxyMode::Audit => "audit".to_owned(),
            },
            upstream: upstream.to_owned(),
            window_secs: secs,
            license_tier: license.tier_label().to_owned(),
            license_summary: license.summary(),
            intercepted_queries: snap.frontend_queries_total,
            actual_upstream_queries: snap.backend_queries_total,
            projected_queries: projected,
            queries_eliminated: eliminated,
            queries_eliminated_across_connections: snap.eliminated_across_connections,
            collapse_ratio,
            query_reduction_pct,
            observed_qps: snap.frontend_queries_total as f64 / secs,
            projected_qps: projected as f64 / secs,
            latency_saved_ms: eliminated as f64 * assumptions.est_rtt_ms,
            n1_chains_detected: snap.chains.len(),
            fail_closed_total: snap.fail_closed_total,
            mvcc_write_flushes: snap.mvcc_write_flushes,
            assumptions: assumptions.clone(),
            rds_multi_az: rds_estimate(query_reduction_pct),
            aurora_serverless_v2: aurora_estimate(
                eliminated,
                snap.frontend_queries_total,
                secs,
                assumptions,
            ),
            waste,
            chains: snap
                .chains
                .iter()
                .enumerate()
                .map(|(i, c)| chain_report(i + 1, c, run))
                .collect(),
        }
    }

    fn run_cost(&self) -> RunCost {
        RunCost {
            queries: self.intercepted_queries,
            db_time_ms: self.waste.as_ref().map_or(0.0, |w| w.total_db_time_ms),
        }
    }

    /// What the chains outside the baseline cost.
    fn costs(&self) -> Vec<ChainCost<'_>> {
        self.chains
            .iter()
            .filter(|c| !c.baselined)
            .filter_map(|c| {
                Some(ChainCost {
                    join_key: &c.join_key,
                    origin: c.origin.as_deref(),
                    queries: c.observed_child_queries,
                    avoidable: c.queries_eliminated,
                    db_time_ms: c.waste?.db_time_ms,
                    all_lookups: c.all_lookups,
                })
            })
            .collect()
    }

    /// The waste summary for the terminal. Empty without chains outside the baseline.
    pub fn waste_summary(&self) -> String {
        render_waste_summary(&self.costs(), self.run_cost())
    }
}

/// `1.5 ms`
fn ms(value: f64) -> String {
    format!("{value:.1} ms")
}

/// `91.0% of DB time, 95.2% of queries`
fn shares(c: &ChainCost<'_>, run: RunCost) -> String {
    format!(
        "{:.1}% of DB time, {:.1}% of queries",
        share(c.db_time_ms, run.db_time_ms),
        share(c.queries as f64, run.queries as f64)
    )
}

/// `380 of these 400 queries are avoidable.`, or why the numbers in the table don't add up.
fn avoidable(costs: &[ChainCost<'_>]) -> String {
    if let Some(note) = overlap_note(costs) {
        return note.to_owned();
    }
    let sum = |f: fn(&ChainCost<'_>) -> u64| costs.iter().map(f).sum::<u64>();
    format!("{} of these {} queries are avoidable.", sum(|c| c.avoidable), sum(|c| c.queries))
}

fn waste_markdown(md: &mut String, a: &AuditReport) {
    let (costs, run) = (a.costs(), a.run_cost());
    if costs.is_empty() {
        return;
    }
    let _ = writeln!(md, "### Waste summary\n");
    let _ = writeln!(md, "**{}.** {}\n", headline(&costs, run), avoidable(&costs));
    let _ = writeln!(md, "| Chain | Origin | Queries | DB Time | Share of Total |");
    let _ = writeln!(md, "|---|---|---:|---:|---|");
    for c in &costs {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} | {} |",
            md_inline(c.join_key),
            c.origin.map_or_else(|| "-".to_owned(), |o| format!("`{}`", md_inline(o))),
            c.queries,
            ms(c.db_time_ms),
            shares(c, run),
        );
    }
    let _ = writeln!(
        md,
        "| **Whole run** | | {} | {} | |\n\n_{DB_TIME_NOTE}_\n",
        run.queries,
        ms(run.db_time_ms)
    );
}

fn waste_html(h: &mut String, a: &AuditReport) {
    let (costs, run) = (a.costs(), a.run_cost());
    if costs.is_empty() {
        return;
    }
    let _ = write!(
        h,
        "<h2>Waste summary</h2><p><strong>{}.</strong> {}</p><table><tr><th>Chain</th><th>Origin</th><th class=\"n\">Queries</th><th class=\"n\">DB time</th><th>Share of total</th></tr>",
        headline(&costs, run),
        avoidable(&costs)
    );
    for c in costs.iter().take(25) {
        let _ = write!(
            h,
            "<tr><td>{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td>{}</td></tr>",
            html_escape(c.join_key),
            html_escape(c.origin.unwrap_or("-")),
            c.queries,
            ms(c.db_time_ms),
            shares(c, run),
        );
    }
    let _ = write!(
        h,
        "<tr><td>Whole run</td><td></td><td class=\"n\">{}</td><td class=\"n\">{}</td><td></td></tr></table><p class=\"note\">{DB_TIME_NOTE}</p>",
        run.queries,
        ms(run.db_time_ms)
    );
}

// -------------------------------------------------------------------------------------------
// ci-gate policy
// -------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct CiPolicy {
    pub max_n1_chains: u64,
    pub max_eliminated_queries: Option<u64>,
    pub max_amplification: Option<f64>,
    pub allow_zero_queries: bool,
    /// `0` = check off.
    pub max_unbounded_rows: u64,
    pub block_unsafe_ddl: bool,
    pub require_lock_timeout: bool,
    pub fail_on_all_exempt_ddl: bool,
    /// `None` = possible loops are listed, and never fail the run.
    pub max_possible_loops: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyCheck {
    pub rule: String,
    pub limit: String,
    pub observed: String,
    pub passed: bool,
}

impl PolicyCheck {
    /// One line saying why this check failed.
    pub fn failure(&self) -> String {
        match self.rule.as_str() {
            RULE_UNBOUNDED => format!(
                "{RULE_UNBOUNDED} reached: a SELECT without LIMIT returned {} rows (threshold {})",
                self.observed, self.limit
            ),
            RULE_DDL => format!(
                "{RULE_DDL}: {} migration statement(s) take a dangerous lock",
                self.observed
            ),
            RULE_LOCK_TIMEOUT => format!(
                "{RULE_LOCK_TIMEOUT}: {} migration statement(s) wait for a lock without a lock_timeout",
                self.observed
            ),
            RULE_ALL_EXEMPT => format!("{RULE_ALL_EXEMPT}: {}", self.observed),
            _ => format!(
                "{} exceeded: observed {} > limit {}",
                self.rule, self.observed, self.limit
            ),
        }
    }
}

const RULE_CHAINS: &str = "max-n1-chains";
const RULE_ELIMINATED: &str = "max-eliminated-queries";
const RULE_AMPLIFICATION: &str = "max-amplification";
const RULE_UNBOUNDED: &str = "max-unbounded-rows";
const RULE_DDL: &str = "block-unsafe-ddl";
const RULE_LOCK_TIMEOUT: &str = "require-lock-timeout";
const RULE_ALL_EXEMPT: &str = "fail-on-all-exempt-ddl";
const RULE_LOOPS: &str = "max-possible-loops";
const LOOPS_LISTED: usize = 10;

/// What the terminal, Markdown and HTML reports say above the possible loops.
pub fn loops_note(policy: &CiPolicy, total: u64) -> String {
    let effect = match policy.max_possible_loops {
        None => "They did not fail this run.",
        Some(limit) if total <= limit => "They are within the limit you set.",
        Some(_) => "There are more than the limit you set.",
    };
    format!(
        "Queries that ran with at least {MIN_LOOP_VALUES} different values in a row, but no earlier result holds those values, so this is no proof of an N+1. A test that loads several records one by one looks the same. {effect}"
    )
}

pub fn loop_line(l: &PossibleLoop) -> String {
    let times = if l.loops > 1 { format!(", {} loops", l.loops) } else { String::new() };
    format!("{} queries in a row{times}", l.longest)
}
const LOOPS_FIX: &str = "If the code loops over a list of keys, fetch all of them with one query: WHERE key = ANY($1).";
/// Explains statements the migration check deliberately let through.
pub fn new_table_note(n: u64) -> String {
    format!(
        "{n} statement(s) were not counted because their table was created earlier in this run, so your deployed app cannot be using it yet. On an empty database that is true of every table: to check new migrations, apply your main branch's migrations first and gate only the new ones."
    )
}

/// The migration check ran, but all it saw were new tables. Without this, that looks like a clean result.
pub fn all_exempt_warning(n: u64) -> String {
    format!(
        "No existing table was checked. All {} that would be risky changed tables that were created earlier in this run, which are exempt. That is what a fresh CI database looks like when every migration runs from scratch, and a dangerous migration passes there too. Apply your base branch's migrations first, outside Rowtrap, and gate only the new ones: the action input base-migrate-command does both. If this change only adds new tables, there was nothing to check.",
        counted(n, "migration statement")
    )
}
/// Printed below the migration locks.
const LOCK_NOTE: &str = "Rowtrap sees the statements, not how many rows a table has or how long a lock is held. On an empty or small table, or with a partial index, a build can finish in milliseconds.";
const UNBOUNDED_FIX: &str = "Add a LIMIT and paginate, or stream the rows with a cursor. The result grows with the table, so production returns far more than the test data does.";

#[derive(Debug, Clone, Serialize)]
pub struct CiGateReport {
    pub verdict: String,
    pub exit_code: i32,
    pub test_command: Vec<String>,
    pub test_exit_code: Option<i32>,
    pub listen: String,
    pub policy: CiPolicy,
    pub checks: Vec<PolicyCheck>,
    pub violating_chain_ranks: Vec<usize>,
    /// The tests passed but sent nothing through the tap, so no policy was actually checked.
    pub tap_bypassed: bool,
    /// The migration check saw no change to a table from before the run, only exempt ones.
    pub all_ddl_exempt: bool,
    /// What a reader must know to not misread the verdict.
    pub warnings: Vec<String>,
    pub safety: SafetyFindings,
    /// One sentence for each category that has more findings than are listed.
    pub truncation_notices: Vec<String>,
    pub audit: AuditReport,
    /// Set by `--baseline` and `--write-baseline`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineReport>,
    /// Whether that file changed in git. Only for the Markdown report.
    #[serde(skip)]
    pub baseline_file: BaselineFile,
}

pub const EXIT_POLICY_VIOLATION: i32 = 2;
/// The gate could not do its job: here, because no query reached the tap.
pub const EXIT_TAP_BYPASSED: i32 = 4;
/// The same, because `--fail-on-all-exempt-ddl` was given and only new tables were changed.
pub const EXIT_ALL_DDL_EXEMPT: i32 = EXIT_TAP_BYPASSED;
pub const TAP_BYPASSED_HELP: &str = "The tests passed, but none of their queries went through the Rowtrap tap, so nothing was checked. Set DATABASE_URL in the environment Rowtrap runs in (not inside the test command), or pass the tap's port to your app, for example DB_PORT=$ROWTRAP_PORT. If this suite really runs no queries, use --allow-zero-queries (action input: allow-zero-queries).";

impl CiGateReport {
    pub fn evaluate(
        audit: AuditReport,
        policy: CiPolicy,
        test_command: Vec<String>,
        test_exit_code: Option<i32>,
        listen: String,
        mut safety: SafetyFindings,
    ) -> Self {
        // A loop with a known parent is an N+1 chain, and already in the report.
        let listed = safety.possible_loops.len();
        safety
            .possible_loops
            .retain(|l| !audit.chains.iter().any(|c| c.child_shape == l.shape));
        safety.possible_loops_total -= (listed - safety.possible_loops.len()) as u64;
        let counted_chains = || audit.chains.iter().filter(|c| !c.baselined);
        let chains: u64 = counted_chains()
            .filter(|c| c.is_actionable())
            .map(ChainReport::new_findings)
            .sum();
        let max_amp = counted_chains()
            .map(|c| c.amplification)
            .fold(0.0_f64, f64::max);
        let baselined_eliminated: u64 = audit
            .chains
            .iter()
            .filter(|c| c.baselined)
            .map(|c| c.queries_eliminated)
            .sum();
        let eliminated = audit.queries_eliminated.saturating_sub(baselined_eliminated);
        let mut checks = vec![PolicyCheck {
            rule: RULE_CHAINS.to_owned(),
            limit: policy.max_n1_chains.to_string(),
            observed: chains.to_string(),
            passed: chains <= policy.max_n1_chains,
        }];
        if let Some(limit) = policy.max_eliminated_queries {
            checks.push(PolicyCheck {
                rule: RULE_ELIMINATED.to_owned(),
                limit: limit.to_string(),
                observed: eliminated.to_string(),
                passed: eliminated <= limit,
            });
        }
        if let Some(limit) = policy.max_amplification {
            checks.push(PolicyCheck {
                rule: RULE_AMPLIFICATION.to_owned(),
                limit: format!("{limit:.2}x"),
                observed: format!("{max_amp:.2}x"),
                passed: max_amp <= limit,
            });
        }
        let n1_ok = checks.iter().all(|c| c.passed);
        let unbounded_ok = safety.unbounded_selects.is_empty() && safety.unbounded_selects_total == 0;
        let ddl_ok = safety.unsafe_ddl.is_empty();
        if policy.max_unbounded_rows > 0 {
            checks.push(PolicyCheck {
                rule: RULE_UNBOUNDED.to_owned(),
                limit: policy.max_unbounded_rows.to_string(),
                observed: safety
                    .unbounded_selects
                    .first()
                    .map_or_else(|| "none".to_owned(), |s| s.max_rows.to_string()),
                passed: unbounded_ok,
            });
        }
        if policy.block_unsafe_ddl {
            let dangerous = safety.unsafe_ddl_total - safety.ddl_without_lock_timeout;
            checks.push(PolicyCheck {
                rule: RULE_DDL.to_owned(),
                limit: "0".to_owned(),
                observed: dangerous.to_string(),
                passed: dangerous == 0,
            });
        }
        if policy.require_lock_timeout {
            checks.push(PolicyCheck {
                rule: RULE_LOCK_TIMEOUT.to_owned(),
                limit: "0".to_owned(),
                observed: safety.ddl_without_lock_timeout.to_string(),
                passed: safety.ddl_without_lock_timeout == 0,
            });
        }

        let loops_ok = policy.max_possible_loops.is_none_or(|limit| safety.possible_loops_total <= limit);
        if let Some(limit) = policy.max_possible_loops {
            checks.push(PolicyCheck {
                rule: RULE_LOOPS.to_owned(),
                limit: limit.to_string(),
                observed: safety.possible_loops_total.to_string(),
                passed: loops_ok,
            });
        }

        let chain_rule_failed = chains > policy.max_n1_chains;
        let violating_chain_ranks = counted_chains()
            .filter(|c| {
                (chain_rule_failed && c.is_actionable())
                    || policy
                        .max_amplification
                        .is_some_and(|limit| c.amplification > limit)
            })
            .map(|c| c.rank)
            .collect();

        let policy_ok = checks.iter().all(|c| c.passed);
        let all_ddl_exempt = policy.block_unsafe_ddl && safety.all_ddl_exempt();
        if policy.fail_on_all_exempt_ddl {
            checks.push(PolicyCheck {
                rule: RULE_ALL_EXEMPT.to_owned(),
                limit: "an existing table".to_owned(),
                observed: if all_ddl_exempt { "only new tables were changed" } else { "ok" }.to_owned(),
                passed: !all_ddl_exempt,
            });
        }
        let nothing_gated = policy.fail_on_all_exempt_ddl && all_ddl_exempt;
        let tap_bypassed = test_exit_code == Some(0)
            && audit.intercepted_queries == 0
            && !policy.allow_zero_queries;
        let (verdict, exit_code) = match test_exit_code {
            Some(0) if tap_bypassed => (
                "FAIL: 0 queries intercepted, tests bypassed the tap".to_owned(),
                EXIT_TAP_BYPASSED,
            ),
            Some(0) if policy_ok && nothing_gated => (
                "FAIL: no existing table was checked, every risky migration statement was exempt".to_owned(),
                EXIT_ALL_DDL_EXEMPT,
            ),
            Some(0) if policy_ok => ("PASS".to_owned(), 0),
            Some(0) => {
                let failed: Vec<&str> = [
                    (n1_ok, "N+1"),
                    (unbounded_ok, "unbounded SELECT"),
                    (ddl_ok, "migration lock"),
                    (loops_ok, "possible loop"),
                ]
                .into_iter()
                .filter_map(|(ok, name)| (!ok).then_some(name))
                .collect();
                (
                    format!("FAIL: {} policy violation", failed.join(" + ")),
                    EXIT_POLICY_VIOLATION,
                )
            }
            Some(code) => (format!("FAIL: test command exited with {code}"), code),
            None => ("FAIL: test command terminated by signal".to_owned(), 1),
        };
        Self {
            verdict,
            exit_code,
            test_command,
            test_exit_code,
            listen,
            policy,
            checks,
            violating_chain_ranks,
            tap_bypassed,
            all_ddl_exempt,
            warnings: all_ddl_exempt.then(|| all_exempt_warning(safety.ddl_on_new_tables)).into_iter().collect(),
            truncation_notices: safety.truncation_notices(),
            safety,
            audit,
            baseline: None,
            baseline_file: BaselineFile::None,
        }
    }

    /// The chains to show: all of them, or without the known ones if there is a baseline.
    pub fn new_chains(&self) -> impl Iterator<Item = &ChainReport> {
        self.audit.chains.iter().filter(|c| !c.baselined)
    }

    pub fn policy_passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

/// `1 thing` or `2 things`.
pub fn counted(n: u64, thing: &str) -> String {
    format!("{n} {thing}{}", if n == 1 { "" } else { "s" })
}

// -------------------------------------------------------------------------------------------
// Markdown (GitHub PR / $GITHUB_STEP_SUMMARY)
// -------------------------------------------------------------------------------------------

/// The summary at the top of the Markdown report: what a reviewer has to know first.
fn proof_card(md: &mut String, r: &CiGateReport) {
    let (a, safety) = (&r.audit, &r.safety);
    // A check that did not run must not look like one that found nothing.
    let nothing_ran = a.intercepted_queries == 0 && r.exit_code != 0;
    let check = |ran: bool, rules: &[&str], text: String| {
        let failed = r.checks.iter().any(|c| !c.passed && rules.contains(&c.rule.as_str()));
        match (ran && !nothing_ran, failed) {
            (false, _) => "Not checked".to_owned(),
            (true, true) => format!("❌ {text}"),
            (true, false) => text,
        }
    };
    let verdict = match (r.exit_code, r.test_exit_code) {
        (0, _) => "✅ **PASS**".to_owned(),
        (code, Some(0)) => format!("❌ **FAIL** (exit code {code})"),
        (code, _) => format!("❌ **FAIL** (exit code {code}): the tests failed, so this run may be incomplete"),
    };
    let known = r.baseline.as_ref().map_or(0, |b| b.result.suppressed_n1_chains);
    let chains: u64 = r.new_chains().map(ChainReport::new_findings).sum();
    let chains = if known > 0 { format!("{chains} new, {known} in the baseline") } else { chains.to_string() };
    let loops = safety.possible_loops_total;
    let listed_only = loops > 0 && r.policy.max_possible_loops.is_none();
    let unbounded = safety.unbounded_selects_total;
    let _ = writeln!(md, "| Database Proof Card | Rowtrap {} |\n|---|---|", a.rowtrap_version);
    for (name, value) in [
        ("Verdict", verdict),
        ("Queries tapped", a.intercepted_queries.to_string()),
        ("Projected queries", format!("{} ({} eliminable)", a.projected_queries, a.queries_eliminated)),
        ("N+1 chains", check(true, &[RULE_CHAINS, RULE_ELIMINATED, RULE_AMPLIFICATION], chains)),
        ("Possible loops", check(true, &[RULE_LOOPS], format!("{loops}{}", if listed_only { " (listed only)" } else { "" }))),
        ("Unbounded `SELECT`s", check(r.policy.max_unbounded_rows > 0, &[RULE_UNBOUNDED], unbounded.to_string())),
        ("Dangerous migration locks", check(r.policy.block_unsafe_ddl, &[RULE_DDL, RULE_LOCK_TIMEOUT, RULE_ALL_EXEMPT], locks_line(safety))),
        ("Baseline", baseline_line(r)),
    ] {
        let _ = writeln!(md, "| **{name}** | {value} |");
    }
    let _ = writeln!(md);
}

/// Locks that also stop reads are an outage of their own kind, so they are counted apart.
fn locks_line(safety: &SafetyFindings) -> String {
    if safety.all_ddl_exempt() {
        return format!("⚠️ **No existing table was checked**: {} on new tables only", counted(safety.ddl_on_new_tables, "statement"));
    }
    let reads = safety.unsafe_ddl.iter().filter(|d| d.blocks_reads()).count();
    let escalated = safety.unsafe_ddl.iter().filter(|d| d.is_escalated()).count();
    let waits = safety.unsafe_ddl.iter().filter(|d| d.rule == DdlRule::DdlWithoutLockTimeout).count();
    let writes = safety.unsafe_ddl.len() - reads - waits;
    let mut parts = Vec::new();
    if reads > 0 {
        let held = match escalated {
            0 => String::new(),
            n if n == reads => ", held from earlier in the transaction".to_owned(),
            n => format!(", {n} held from earlier in the transaction"),
        };
        parts.push(format!("**{reads} blocking reads and writes** (`ACCESS EXCLUSIVE`{held})"));
    }
    if writes > 0 {
        parts.push(format!("{writes} blocking writes only"));
    }
    if waits > 0 {
        parts.push(format!("{waits} without a `lock_timeout`"));
    }
    let more = safety.unsafe_ddl_total.saturating_sub(safety.unsafe_ddl.len() as u64);
    if more > 0 {
        parts.push(format!("{more} more not listed"));
    }
    if parts.is_empty() {
        parts.push("0".to_owned());
    }
    let mut line = parts.join(", ");
    if safety.ddl_on_new_tables > 0 {
        line += &format!(" ({} on new tables not counted)", counted(safety.ddl_on_new_tables, "statement"));
    }
    line
}

/// Adding to the baseline is the quietest way to turn a build green, so a change is pointed out.
fn baseline_line(r: &CiGateReport) -> String {
    let code = |s: &str| format!("`{}`", md_inline(&s.replace(['\n', '\r'], " ")));
    if let Some(b) = r.baseline.as_ref().filter(|b| b.writing) {
        return if b.written {
            format!("Written by this run: {}. Review it before you commit it", code(&b.path))
        } else {
            format!("Not written: {}", code(&b.path))
        };
    }
    let (path, state, used) = match &r.baseline_file {
        BaselineFile::None => return "No baseline configured".to_owned(),
        BaselineFile::Used { path, state } => (code(path), state, true),
        BaselineFile::NotUsed { path, state } => (code(path), state, false),
    };
    let text = match state {
        GitState::Unknown => format!("{path} (no git information)"),
        GitState::Unchanged(branch) => format!("✅ Unchanged: {path}, compared with {}", code(branch)),
        GitState::NoBranch => format!(
            "{path} has no uncommitted changes. Not compared with the base branch, which is not in this checkout (`fetch-depth: 2` adds it for a pull request)"
        ),
        GitState::Uncommitted => format!("⚠️ **Modified in working tree**: {path} differs from the last commit"),
        GitState::NotCommitted => format!("⚠️ **Modified in working tree**: {path} is not committed"),
        GitState::ChangedSince(branch) => format!("⚠️ **Modified in this branch's diff**: {path} differs from {}", code(branch)),
        GitState::AddedSince(branch) => format!("⚠️ **Modified in this branch's diff**: {path} is new, not in {}", code(branch)),
    };
    let warning = text.starts_with('⚠');
    match (used, warning) {
        (true, true) => format!("{text}. Review it: every entry hides a finding"),
        (true, false) => text,
        (false, _) => format!("{text}. Not used by this run"),
    }
}

pub fn render_ci_markdown(r: &CiGateReport) -> String {
    let a = &r.audit;
    let mut md = String::new();
    let icon = if r.exit_code == 0 { "✅" } else { "❌" };
    let _ = writeln!(md, "## {icon} Rowtrap Gate: {}", r.verdict);
    let _ = writeln!(md);
    proof_card(&mut md, r);
    let _ = writeln!(
        md,
        "`{}` | license: **{}** | Rowtrap {}",
        md_inline(&r.test_command.join(" ")),
        a.license_tier,
        a.rowtrap_version
    );
    let _ = writeln!(md);
    if r.tap_bypassed {
        let _ = writeln!(md, "> {TAP_BYPASSED_HELP}\n");
    }
    for warning in &r.warnings {
        let _ = writeln!(md, "> [!WARNING]\n> {warning}\n");
    }
    let _ = writeln!(md, "| Policy | Limit | Observed | Result |");
    let _ = writeln!(md, "|---|---:|---:|:---:|");
    for c in &r.checks {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} |",
            c.rule,
            c.limit,
            c.observed,
            if c.passed { "pass" } else { "**FAIL**" }
        );
    }
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "**{} queries intercepted → {} with Rowtrap** ({} eliminated, {:.2}x collapse, {:.1}% fewer backend round trips; ~{:.1} ms saved at {:.1} ms RTT).",
        a.intercepted_queries,
        a.projected_queries,
        a.queries_eliminated,
        a.collapse_ratio,
        a.query_reduction_pct,
        a.latency_saved_ms,
        a.assumptions.est_rtt_ms
    );
    let _ = writeln!(md);
    if let Some(b) = &r.baseline {
        let _ = writeln!(md, "### Baseline\n");
        let _ = writeln!(md, "**{}**\n", md_inline(&b.summary()));
        if let Some(note) = b.stale_note() {
            let _ = writeln!(md, "_{note}_\n");
            for line in b.stale_lines() {
                let _ = writeln!(md, "- `{}`", md_inline(&line));
            }
            let _ = writeln!(md);
        }
    }
    waste_markdown(&mut md, a);
    if a.chains.is_empty() {
        let _ = writeln!(md, "No N+1 waterfall chains detected.");
    } else if r.new_chains().next().is_none() {
        let _ = writeln!(md, "No N+1 waterfall chains outside the baseline.");
    } else {
        let new = if r.baseline.is_some() { "New" } else { "Detected" };
        let _ = writeln!(md, "### {new} N+1 waterfall chains");
        let _ = writeln!(md);
        for c in r.new_chains() {
            let flag = if r.violating_chain_ranks.contains(&c.rank) {
                " — **violates policy**"
            } else {
                ""
            };
            let _ = writeln!(
                md,
                "#### Chain {}: `{}`{}",
                c.rank,
                md_inline(&c.join_key),
                flag
            );
            let _ = writeln!(
                md,
                "{} child queries for one parent result → {} with Rowtrap ({} batched) — **{:.1}x amplification**, {} round trips eliminated",
                c.observed_child_queries,
                c.projected_child_queries,
                c.projected_batched_queries,
                c.amplification,
                c.queries_eliminated
            );
            if let Some(origin) = &c.origin {
                let _ = writeln!(md, "\nMost often called from `{}`", md_inline(origin));
            }
            let _ = writeln!(md);
            let _ = writeln!(md, "Parent:");
            let _ = writeln!(md, "{}", md_sql(&pretty_sql(&c.parent_sql)));
            for parent in &c.more_new_parents {
                let _ = writeln!(md, "Another new parent:");
                let _ = writeln!(md, "{}", md_sql(&pretty_sql(parent)));
            }
            let _ = writeln!(md, "Child (executed once per parent row):");
            let _ = writeln!(md, "{}", md_sql(&pretty_sql(&c.child_sql_example)));
            let _ = writeln!(md);
        }
        let _ = writeln!(
            md,
            "_Fix: eager-load the child relation (e.g. `selectinload` / `includes` / `Preload`) or fetch children with `WHERE {} = ANY($1)` once per parent result._",
            r.new_chains()
                .next()
                .map(|c| c.child_column.as_str())
                .unwrap_or("fk")
        );
    }
    if !r.safety.unbounded_selects.is_empty() {
        let _ = writeln!(md, "\n### Unbounded SELECTs\n");
        for s in &r.safety.unbounded_selects {
            let _ = writeln!(
                md,
                "**{} rows returned without a `LIMIT`** ({} execution(s) at or above the threshold)",
                s.max_rows, s.executions
            );
            if let Some(origin) = &s.origin {
                let _ = writeln!(md, "\nMost often called from `{}`\n", md_inline(origin.label()));
            }
            let _ = writeln!(md, "{}", md_sql(&pretty_sql(&s.sql)));
        }
        let _ = writeln!(md, "_Fix: {UNBOUNDED_FIX}_");
    }
    if !r.safety.unsafe_ddl.is_empty() {
        let _ = writeln!(md, "\n### Dangerous migration locks\n");
        for d in &r.safety.unsafe_ddl {
            let _ = writeln!(md, "**{}**: {}", d.rule.title(), md_text(&d.lock_risk));
            let _ = writeln!(md, "{}", md_sql(&d.sql));
            let _ = writeln!(md, "_Fix: {}_\n", d.fix);
        }
        let _ = writeln!(md, "{LOCK_NOTE}");
    }
    if !r.safety.possible_loops.is_empty() {
        let _ = writeln!(md, "\n### Possible loops\n\n{}\n", loops_note(&r.policy, r.safety.possible_loops_total));
        for l in r.safety.possible_loops.iter().take(LOOPS_LISTED) {
            let origin = l.origin.as_ref().map(|o| format!(", most often called from `{}`", md_inline(o.label())));
            let _ = writeln!(md, "**{}**{}", loop_line(l), origin.unwrap_or_default());
            let _ = writeln!(md, "{}", md_sql(&pretty_sql(&l.sql)));
        }
        if r.safety.possible_loops_total > LOOPS_LISTED as u64 {
            let _ = writeln!(md, "The JSON report lists all {}.\n", r.safety.possible_loops_total);
        }
        let _ = writeln!(md, "_Fix: {LOOPS_FIX}_");
    }
    for notice in &r.truncation_notices {
        let _ = writeln!(md, "\n**{notice}**");
    }
    if r.safety.ddl_on_new_tables > 0 && !r.all_ddl_exempt {
        let _ = writeln!(md, "\n_Migration check: {}_", new_table_note(r.safety.ddl_on_new_tables));
    }
    md
}

/// Plain text that can contain a quoted table name with any characters in it.
fn md_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '\n' | '\r' => out.push(' '),
            '`' | '*' | '[' | ']' | '\\' | '|' => out.extend(['\\', ch]),
            c => out.push(c),
        }
    }
    out
}

fn md_inline(s: &str) -> String {
    s.replace('`', "'").replace('|', "\\|")
}

// -------------------------------------------------------------------------------------------
// JUnit XML
// -------------------------------------------------------------------------------------------

/// The line that names the call site, if there is one.
fn origin_line(origin: Option<&str>) -> String {
    origin.map(|o| format!("\norigin: {o}")).unwrap_or_default()
}

pub fn render_ci_junit(r: &CiGateReport) -> String {
    let a = &r.audit;
    let mut cases: Vec<(String, String, Option<(String, String)>)> = Vec::new();
    let test_ok = r.test_exit_code == Some(0);
    cases.push((
        "rowtrap.ci_gate".to_owned(),
        "test command exit status".to_owned(),
        (!test_ok).then(|| {
            (
                format!("test command exited with {:?}", r.test_exit_code),
                r.test_command.join(" "),
            )
        }),
    ));
    if r.tap_bypassed {
        cases.push((
            "rowtrap.ci_gate".to_owned(),
            "queries went through the tap".to_owned(),
            Some((r.verdict.clone(), TAP_BYPASSED_HELP.to_owned())),
        ));
    }
    for c in &r.checks {
        cases.push((
            "rowtrap.ci_gate.policy".to_owned(),
            format!("{} (limit {})", c.rule, c.limit),
            (!c.passed).then(|| {
                (
                    c.failure(),
                    format!(
                        "{} N+1 chain(s), {} unbounded SELECT(s), {} unsafe migration statement(s) detected",
                        r.new_chains().count(),
                        r.safety.unbounded_selects_total,
                        r.safety.unsafe_ddl_total
                    ),
                )
            }),
        ));
    }
    for c in r.new_chains() {
        let violating = r.violating_chain_ranks.contains(&c.rank);
        cases.push((
            "rowtrap.ci_gate.n1_chain".to_owned(),
            format!("chain {}: {}", c.rank, c.join_key),
            violating.then(|| {
                (
                    format!(
                        "N+1 waterfall: {} child queries -> {} with Rowtrap ({:.1}x amplification, {} eliminated)",
                        c.observed_child_queries,
                        c.projected_child_queries,
                        c.amplification,
                        c.queries_eliminated
                    ),
                    format!(
                        "parent: {}\nchild: {}\njoin key: {}{}",
                        std::iter::once(&c.parent_sql)
                            .chain(&c.more_new_parents)
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join("\nparent: "),
                        c.child_sql_example,
                        c.join_key,
                        origin_line(c.origin.as_deref())
                    ),
                )
            }),
        ));
    }
    for (i, s) in r.safety.unbounded_selects.iter().enumerate() {
        cases.push((
            "rowtrap.ci_gate.unbounded_select".to_owned(),
            format!("unbounded SELECT {}", i + 1),
            Some((
                format!("SELECT without LIMIT returned {} rows", s.max_rows),
                format!(
                    "query: {}{}\nfix: {UNBOUNDED_FIX}",
                    s.sql,
                    origin_line(s.origin.as_ref().map(|o| o.label()))
                ),
            )),
        ));
    }
    for (i, d) in r.safety.unsafe_ddl.iter().enumerate() {
        cases.push((
            "rowtrap.ci_gate.unsafe_ddl".to_owned(),
            format!("migration statement {}: {}", i + 1, d.rule.title()),
            Some((
                format!("{}: {}", d.rule.title(), d.lock_risk),
                format!("statement: {}\nfix: {}", d.sql, d.fix),
            )),
        ));
    }
    let too_many_loops = r.checks.iter().any(|c| c.rule == RULE_LOOPS && !c.passed);
    for (i, l) in r.safety.possible_loops.iter().enumerate().filter(|_| too_many_loops) {
        cases.push((
            "rowtrap.ci_gate.possible_loop".to_owned(),
            format!("possible loop {}", i + 1),
            Some((
                loop_line(l),
                format!("query: {}{}\nfix: {LOOPS_FIX}", l.sql, origin_line(l.origin.as_ref().map(|o| o.label()))),
            )),
        ));
    }
    let failures = cases.iter().filter(|c| c.2.is_some()).count();
    let mut x = String::new();
    let _ = writeln!(x, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        x,
        r#"<testsuites name="rowtrap-ci-gate" tests="{}" failures="{}" errors="0">"#,
        cases.len(),
        failures
    );
    let _ = writeln!(
        x,
        r#"  <testsuite name="rowtrap N+1 gate" tests="{}" failures="{}" errors="0" skipped="0" time="{:.3}">"#,
        cases.len(),
        failures,
        a.window_secs
    );
    let _ = writeln!(x, "    <properties>");
    let mut properties = vec![
        ("intercepted_queries", a.intercepted_queries),
        ("projected_queries", a.projected_queries),
        ("queries_eliminated", a.queries_eliminated),
        ("n1_chains_detected", a.n1_chains_detected as u64),
        ("unbounded_selects", r.safety.unbounded_selects_total),
        ("unsafe_ddl", r.safety.unsafe_ddl_total),
        ("ddl_on_new_tables", r.safety.ddl_on_new_tables),
        ("ddl_on_existing_tables", r.safety.ddl_on_existing_tables),
        ("possible_loops", r.safety.possible_loops_total),
    ];
    if let Some(b) = &r.baseline {
        let s = &b.result;
        properties.extend([
            ("baseline_new", s.new_n1_chains + s.new_unbounded_selects),
            ("baseline_suppressed", s.suppressed_n1_chains + s.suppressed_unbounded_selects),
            ("baseline_stale", b.stale() as u64),
        ]);
    }
    for (name, value) in properties {
        let _ = writeln!(x, r#"      <property name="{name}" value="{value}"/>"#);
    }
    let _ = writeln!(x, "    </properties>");
    for (classname, name, failure) in &cases {
        match failure {
            None => {
                let _ = writeln!(
                    x,
                    r#"    <testcase classname="{}" name="{}"/>"#,
                    xml_escape(classname),
                    xml_escape(name)
                );
            }
            Some((msg, body)) => {
                let _ = writeln!(
                    x,
                    r#"    <testcase classname="{}" name="{}">"#,
                    xml_escape(classname),
                    xml_escape(name)
                );
                let _ = writeln!(
                    x,
                    r#"      <failure message="{}" type="N1Regression">{}</failure>"#,
                    xml_escape(msg),
                    xml_escape(body)
                );
                let _ = writeln!(x, "    </testcase>");
            }
        }
    }
    let mut notes = r.truncation_notices.clone();
    if let Some(b) = &r.baseline {
        notes.push(b.summary());
        notes.extend(b.stale_note());
        notes.extend(b.stale_lines());
    }
    if !notes.is_empty() {
        let _ = writeln!(
            x,
            "    <system-out>{}</system-out>",
            xml_escape(&notes.join("\n"))
        );
    }
    let _ = writeln!(x, "  </testsuite>");
    let _ = writeln!(x, "</testsuites>");
    x
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

// -------------------------------------------------------------------------------------------
// Self-contained HTML
// -------------------------------------------------------------------------------------------

const HTML_CSS: &str = r#"
:root{--ink:#1d2430;--muted:#5b6575;--line:#d9dee7;--bg:#f6f7f9;--card:#fff;--accent:#1f5fbf;--good:#177245;--bad:#b42318;--kw:#7a2e9a;--str:#a15c00;--num:#0b6e6e}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 28px 48px}
header{border-bottom:2px solid var(--ink);padding-bottom:14px;margin-bottom:22px}
h1{font-size:24px;margin:0 0 4px}
h2{font-size:17px;margin:30px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:0 0 6px}
.meta{color:var(--muted);font-size:12.5px}
.verdict{display:inline-block;margin-top:10px;padding:5px 12px;border-radius:4px;font-weight:600;color:#fff}
.verdict.pass{background:var(--good);color:#fff} .verdict.fail{background:var(--bad);color:#fff}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:12px 14px}
.kpi .v{font-size:22px;font-weight:650;font-variant-numeric:tabular-nums}
.kpi .l{color:var(--muted);font-size:12px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:6px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600;background:#fafbfc}
td.n,th.n{text-align:right}
.pass{color:var(--good);font-weight:600} .fail{color:var(--bad);font-weight:600}
.chain{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:6px;padding:14px 16px;margin:0 0 14px;page-break-inside:avoid}
.chain.violation{border-left-color:var(--bad)}
.chain .stats{color:var(--muted);font-size:12.5px;margin-bottom:8px}
.label{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:8px 0 3px}
pre{margin:0;background:#f3f5f8;border:1px solid var(--line);border-radius:4px;padding:9px 11px;overflow-x:auto;font:12.5px/1.45 "SF Mono",Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
.kw{color:var(--kw);font-weight:600} .st{color:var(--str)} .nu{color:var(--num)}
.note{color:var(--muted);font-size:12px;margin-top:6px}
footer{margin-top:36px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:10px}
@media print{body{background:#fff}main{padding:0}.kpi,.chain,table{border-color:#bbb}h2{page-break-after:avoid}}
@media (max-width:760px){.kpis{grid-template-columns:repeat(2,1fr)}}
"#;

pub fn render_audit_html(a: &AuditReport, ci: Option<&CiGateReport>) -> String {
    let mut h = String::with_capacity(32 * 1024);
    let title = if ci.is_some() {
        "Rowtrap CI Gate Report"
    } else {
        "Rowtrap Executive N+1 Audit Report"
    };
    let _ = write!(
        h,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{title}</title>\n<style>{HTML_CSS}</style>\n</head>\n<body>\n<main>\n"
    );
    let _ = write!(
        h,
        "<header><h1>{title}</h1><div class=\"meta\">Generated {} UTC &middot; Rowtrap {} &middot; mode: {} &middot; upstream: {} &middot; window: {:.2}s &middot; license: {}</div>",
        html_escape(&a.generated_at_utc),
        html_escape(a.rowtrap_version),
        html_escape(&a.mode),
        html_escape(&a.upstream),
        a.window_secs,
        html_escape(&a.license_summary)
    );
    if let Some(r) = ci {
        let cls = if r.exit_code == 0 { "pass" } else { "fail" };
        let _ = write!(
            h,
            "<div class=\"verdict {cls}\">{}</div>",
            html_escape(&r.verdict)
        );
        if r.tap_bypassed {
            let _ = write!(h, "<p>{}</p>", html_escape(TAP_BYPASSED_HELP));
        }
    }
    h.push_str("</header>\n");

    // KPIs
    h.push_str("<section class=\"kpis\">");
    kpi(&mut h, &a.intercepted_queries.to_string(), "Intercepted queries");
    kpi(
        &mut h,
        &a.projected_queries.to_string(),
        "Projected Rowtrap queries",
    );
    kpi(&mut h, &format!("{:.2}x", a.collapse_ratio), "Collapse ratio");
    kpi(
        &mut h,
        &format!("{:.1}%", a.query_reduction_pct),
        "Backend QPS reduction",
    );
    kpi(&mut h, &a.queries_eliminated.to_string(), "Round trips eliminated");
    kpi(
        &mut h,
        &format!("{:.1} &rarr; {:.1}", a.observed_qps, a.projected_qps),
        "QPS observed &rarr; projected",
    );
    kpi(
        &mut h,
        &format!("{:.1} ms", a.latency_saved_ms),
        &format!("Latency saved @ {:.1} ms RTT", a.assumptions.est_rtt_ms),
    );
    kpi(&mut h, &a.n1_chains_detected.to_string(), "N+1 chains detected");
    h.push_str("</section>\n");
    waste_html(&mut h, a);

    if let Some(r) = ci {
        h.push_str("<h2>CI policy</h2><table><tr><th>Rule</th><th class=\"n\">Limit</th><th class=\"n\">Observed</th><th>Result</th></tr>");
        for c in &r.checks {
            let _ = write!(
                h,
                "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"{}\">{}</td></tr>",
                html_escape(&c.rule),
                html_escape(&c.limit),
                html_escape(&c.observed),
                if c.passed { "pass" } else { "fail" },
                if c.passed { "pass" } else { "FAIL" }
            );
        }
        let _ = write!(
            h,
            "</table><p class=\"note\">Test command: <code>{}</code> &middot; exit code: {}</p>",
            html_escape(&r.test_command.join(" ")),
            r.test_exit_code
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        );
        if let Some(b) = &r.baseline {
            let _ = write!(h, "<h2>Baseline</h2><p><strong>{}</strong></p>", html_escape(&b.summary()));
            if let Some(note) = b.stale_note() {
                let _ = write!(h, "<p class=\"note\">{}</p><ul>", html_escape(&note));
                for line in b.stale_lines() {
                    let _ = write!(h, "<li><code>{}</code></li>", html_escape(&line));
                }
                h.push_str("</ul>");
            }
        }
    }

    // Savings
    let rds = &a.rds_multi_az;
    let au = &a.aurora_serverless_v2;
    h.push_str("<h2>Estimated infrastructure savings</h2><table><tr><th>Platform</th><th>Basis</th><th class=\"n\">Monthly</th><th class=\"n\">Annual</th></tr>");
    let _ = write!(
        h,
        "<tr><td>AWS RDS PostgreSQL Multi-AZ compute</td><td>{} &rarr; {}</td><td class=\"n\">${}</td><td class=\"n\">${}</td></tr>",
        html_escape(rds.from_instance),
        html_escape(rds.to_instance),
        money(rds.monthly_usd),
        money(rds.annual_usd)
    );
    let _ = write!(
        h,
        "<tr><td>AWS Aurora Serverless v2 (ACU + I/O)</td><td>{} eliminated queries/month: ACU ${} + I/O ${}</td><td class=\"n\">${}</td><td class=\"n\">${}</td></tr></table>",
        compact_number(au.monthly_eliminated_queries),
        money(au.monthly_acu_usd),
        money(au.monthly_io_usd),
        money(au.monthly_usd),
        money(au.annual_usd)
    );
    let asm = &a.assumptions;
    let _ = write!(
        h,
        "<p class=\"note\">Assumptions (override via CLI flags): RTT {:.2} ms; Aurora {:.2} I/Os per query at ${:.2}/1M I/Os; {:.4} ACU-seconds per query at ${:.3}/ACU-hour; {}; {} h/month. RDS figure: {}. Estimates are projections from the audited traffic, not billing data.</p>",
        asm.est_rtt_ms,
        asm.aurora_io_per_query,
        asm.aurora_io_usd_per_million,
        asm.aurora_acu_seconds_per_query,
        asm.aurora_acu_hour_usd,
        match asm.production_qps {
            Some(q) => format!("projected at {q:.1} sustained production QPS"),
            None => "projected at the observed audit-window QPS".to_owned(),
        },
        HOURS_PER_MONTH,
        html_escape(rds.model)
    );

    if ci.is_none() && a.queries_eliminated_across_connections > 0 {
        let _ = write!(
            h,
            "<p class=\"note\">{} of the {} eliminated queries can only be saved by fixing the code: {}.</p>",
            a.queries_eliminated_across_connections,
            a.queries_eliminated,
            html_escape(ACROSS_CONNECTIONS_NOTE)
        );
    }

    // Chains
    h.push_str("<h2>Top N+1 waterfall chains</h2>");
    let new_chains = || a.chains.iter().filter(|c| !c.baselined);
    if a.chains.is_empty() {
        h.push_str("<p>No N+1 waterfall chains were detected in the audited traffic.</p>");
    } else if new_chains().next().is_none() {
        h.push_str("<p>No N+1 waterfall chains outside the baseline.</p>");
    }
    for c in new_chains().take(25) {
        let violating = ci.is_some_and(|r| r.violating_chain_ranks.contains(&c.rank));
        let _ = write!(
            h,
            "<div class=\"chain{}\"><h3>Chain {} &middot; {}</h3><div class=\"stats\">{} child queries &rarr; {} with Rowtrap &middot; {:.1}x amplification &middot; {} round trips eliminated{}{}</div>",
            if violating { " violation" } else { "" },
            c.rank,
            html_escape(&c.join_key),
            c.observed_child_queries,
            c.projected_child_queries,
            c.amplification,
            c.queries_eliminated,
            origin_html(c.origin.as_deref()),
            if violating { " &middot; <span class=\"fail\">violates CI policy</span>" } else { "" }
        );
        let _ = write!(
            h,
            "<div class=\"label\">Parent query</div><pre>{}</pre><div class=\"label\">Child query (once per parent row)</div><pre>{}</pre></div>\n",
            std::iter::once(&c.parent_sql)
                .chain(&c.more_new_parents)
                .map(|sql| highlight_sql(&pretty_sql(sql)))
                .collect::<Vec<_>>()
                .join("</pre><div class=\"label\">Another new parent query</div><pre>"),
            highlight_sql(&pretty_sql(&c.child_sql_example))
        );
    }
    if let Some(r) = ci {
        render_safety_html(&mut h, &r.safety, &r.policy);
    }
    let _ = write!(
        h,
        "<h2>Safety</h2><table><tr><td>Fail-closed (non-rewritten) statements</td><td class=\"n\">{}</td></tr><tr><td>MVCC write-barrier buffer flushes</td><td class=\"n\">{}</td></tr><tr><td>Actual upstream queries during audit (zero rewrite)</td><td class=\"n\">{}</td></tr></table>",
        a.fail_closed_total, a.mvcc_write_flushes, a.actual_upstream_queries
    );
    h.push_str("<footer>Produced by Rowtrap in passive wire-tap audit mode: queries were forwarded unmodified; projections show what active collapsing would issue. Self-contained document: no scripts, fonts or external resources.</footer>\n</main>\n</body>\n</html>\n");
    h
}

fn origin_html(origin: Option<&str>) -> String {
    origin
        .map(|o| format!(" &middot; most often called from <code>{}</code>", html_escape(o)))
        .unwrap_or_default()
}

fn render_safety_html(h: &mut String, safety: &SafetyFindings, policy: &CiPolicy) {
    if !safety.unbounded_selects.is_empty() {
        h.push_str("<h2>Unbounded SELECTs</h2>");
    }
    for s in &safety.unbounded_selects {
        let _ = write!(
            h,
            "<div class=\"chain bad\"><h3>{} rows without a LIMIT</h3><div class=\"stats\">{} execution(s) at or above the threshold{}</div><pre>{}</pre><p>{}</p></div>\n",
            s.max_rows,
            s.executions,
            origin_html(s.origin.as_ref().map(|o| o.label())),
            highlight_sql(&pretty_sql(&s.sql)),
            html_escape(UNBOUNDED_FIX)
        );
    }
    if !safety.unsafe_ddl.is_empty() {
        let _ = write!(h, "<h2>Dangerous migration locks</h2><p>{}</p>", html_escape(LOCK_NOTE));
    }
    for d in &safety.unsafe_ddl {
        let _ = write!(
            h,
            "<div class=\"chain bad\"><h3>{}</h3><div class=\"stats\">{}</div><pre>{}</pre><p>{}</p></div>\n",
            html_escape(d.rule.title()),
            html_escape(&d.lock_risk),
            highlight_sql(&d.sql),
            html_escape(d.fix)
        );
    }
    if !safety.possible_loops.is_empty() {
        let note = loops_note(policy, safety.possible_loops_total);
        let _ = write!(h, "<h2>Possible loops</h2><p>{}</p>", html_escape(&note));
    }
    for l in &safety.possible_loops {
        let _ = write!(
            h,
            "<div class=\"chain\"><h3>{}</h3><div class=\"stats\">{} execution(s){}</div><pre>{}</pre><p>{}</p></div>\n",
            html_escape(&loop_line(l)),
            l.executions,
            origin_html(l.origin.as_ref().map(|o| o.label())),
            highlight_sql(&pretty_sql(&l.sql)),
            html_escape(LOOPS_FIX)
        );
    }
    for notice in safety.truncation_notices() {
        let _ = write!(h, "<p><strong>{}</strong></p>", html_escape(&notice));
    }
    if policy.block_unsafe_ddl && safety.all_ddl_exempt() {
        let _ = write!(h, "<p><strong>{}</strong></p>", html_escape(&all_exempt_warning(safety.ddl_on_new_tables)));
    } else if safety.ddl_on_new_tables > 0 {
        let _ = write!(
            h,
            "<p class=\"note\">Migration check: {}</p>",
            html_escape(&new_table_note(safety.ddl_on_new_tables))
        );
    }
}

fn kpi(h: &mut String, value: &str, label: &str) {
    let _ = write!(
        h,
        "<div class=\"kpi\"><div class=\"v\">{value}</div><div class=\"l\">{label}</div></div>"
    );
}

fn money(v: f64) -> String {
    let rounded = v.round() as i64;
    let digits = rounded.abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if rounded < 0 { format!("-{out}") } else { out }
}

fn compact_number(v: f64) -> String {
    if v >= 1e9 {
        format!("{:.2}B", v / 1e9)
    } else if v >= 1e6 {
        format!("{:.2}M", v / 1e6)
    } else if v >= 1e3 {
        format!("{:.1}K", v / 1e3)
    } else {
        format!("{v:.0}")
    }
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const SQL_BREAK_KEYWORDS: &[&str] = &[
    "FROM", "WHERE", "ORDER BY", "GROUP BY", "HAVING", "LIMIT", "OFFSET", "INNER JOIN",
    "LEFT JOIN", "LEFT OUTER JOIN", "JOIN", "CROSS JOIN",
];

const SQL_KEYWORDS: &[&str] = &[
    "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "IS", "NULL", "ORDER", "BY", "GROUP",
    "HAVING", "LIMIT", "OFFSET", "JOIN", "INNER", "LEFT", "OUTER", "CROSS", "ON", "AS", "ASC",
    "DESC", "DISTINCT", "BETWEEN", "LIKE", "ILIKE", "ANY", "ALL", "EXISTS", "CASE", "WHEN", "THEN",
    "ELSE", "END", "LATERAL", "WITH", "UNION", "TRUE", "FALSE", "BIGINT", "INTEGER", "INT", "TEXT",
    "UUID", "VARCHAR",
];

/// Markdown code block whose fence cannot be closed by backticks inside the SQL.
fn md_sql(sql: &str) -> String {
    let longest = sql.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}sql\n{sql}\n{fence}")
}

/// Inserts line breaks before major clauses outside of string literals (display only).
pub fn pretty_sql(sql: &str) -> String {
    let collapsed: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let bytes = collapsed.as_bytes();
    let mut out = String::with_capacity(collapsed.len() + 16);
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch == '\'' {
            in_str = !in_str;
        }
        if !in_str && ch == ' ' {
            let rest = &collapsed[i + 1..];
            let breaks = SQL_BREAK_KEYWORDS.iter().any(|kw| {
                // `get`, not indexing: the keyword's length may end inside a multi-byte character.
                rest.get(..kw.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(kw))
                    && rest[kw.len()..]
                        .chars()
                        .next()
                        .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
            });
            if breaks {
                out.push('\n');
                i += 1;
                continue;
            }
        }
        // push the full UTF-8 char starting at i
        let ch_len = collapsed[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&collapsed[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Escapes and lightly highlights SQL (keywords, string literals, numbers) for HTML.
pub fn highlight_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() * 2);
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            let start = i;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            let lit: String = chars[start..i].iter().collect();
            let _ = write!(out, "<span class=\"st\">{}</span>", html_escape(&lit));
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let prev_is_ident_char = start > 0 && matches!(chars[start - 1], '.' | '$');
            if !prev_is_ident_char && SQL_KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(&word)) {
                let _ = write!(out, "<span class=\"kw\">{}</span>", html_escape(&word));
            } else {
                out.push_str(&html_escape(&word));
            }
        } else if c.is_ascii_digit()
            && (i == 0 || !(chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_' || chars[i - 1] == '$'))
        {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            let _ = write!(out, "<span class=\"nu\">{num}</span>");
        } else {
            out.push_str(&html_escape(&c.to_string()));
            i += 1;
        }
    }
    out
}

pub fn format_utc_now() -> String {
    let now = rowtrap_license::now_unix();
    let secs_of_day = now % 86_400;
    format!(
        "{} {:02}:{:02}:{:02}",
        format_unix_date(now),
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const SAMPLE_RUN: RunCost = RunCost { queries: 51, db_time_ms: 100.0 };

    pub(crate) fn sample_chain() -> ChainReport {
        ChainReport {
            rank: 1,
            parent_sql: "SELECT id FROM orders WHERE user_id = 31 ORDER BY id LIMIT 50".to_owned(),
            parent_table: "orders".to_owned(),
            parent_column: "id".to_owned(),
            child_table: "order_items".to_owned(),
            child_column: "order_id".to_owned(),
            child_template_sql: "SELECT * FROM order_items WHERE order_id = __ROWTRAP_KEY__".to_owned(),
            child_sql_example: "SELECT * FROM order_items WHERE order_id = 1501 AND note = '<b>&'".to_owned(),
            join_key: "orders.id -> order_items.order_id".to_owned(),
            observed_child_queries: 50,
            projected_child_queries: 4,
            projected_batched_queries: 3,
            queries_eliminated: 46,
            amplification: 12.5,
            waste: Some(Waste::new(50, 90.0, SAMPLE_RUN)),
            origin: Some("app/orders.py:42 (/orders)".to_owned()),
            origin_tags: [("file", "app/orders.py".to_owned()), ("line", "42".to_owned())].into(),
            baselined: false,
            more_new_parents: Vec::new(),
            parents: vec![ParentQuery {
                join_key: "orders.id -> order_items.order_id".to_owned(),
                table: "orders".to_owned(),
                sql: "SELECT id FROM orders WHERE user_id = ? ORDER BY id LIMIT ?".to_owned(),
                shape: "select id from orders where user_id = ? order by id limit ?".to_owned(),
            }],
            child_shape: "select * from order_items where order_id = ? and note = ?".to_owned(),
            all_lookups: (1, 50, 90.0),
        }
    }

    pub(crate) fn sample_audit(chains: Vec<ChainReport>) -> AuditReport {
        let assumptions = CostAssumptions::default();
        AuditReport {
            report_version: 1,
            generated_at_utc: "2026-12-20 00:00:00".to_owned(),
            rowtrap_version: "1.0.0",
            mode: "audit".to_owned(),
            upstream: "127.0.0.1:5432".to_owned(),
            window_secs: 2.0,
            license_tier: "community".to_owned(),
            license_summary: "community".to_owned(),
            intercepted_queries: 51,
            actual_upstream_queries: 51,
            projected_queries: 4,
            queries_eliminated: 47,
            queries_eliminated_across_connections: 34,
            collapse_ratio: 12.75,
            query_reduction_pct: 92.2,
            observed_qps: 25.5,
            projected_qps: 2.0,
            latency_saved_ms: 94.0,
            n1_chains_detected: chains.len(),
            fail_closed_total: 0,
            mvcc_write_flushes: 0,
            rds_multi_az: rds_estimate(92.2),
            aurora_serverless_v2: aurora_estimate(47, 51, 2.0, &assumptions),
            assumptions,
            waste: Some(WasteReport {
                total_db_time_ms: SAMPLE_RUN.db_time_ms,
                n1_queries: 50,
                n1: Waste::new(50, 90.0, SAMPLE_RUN),
            }),
            chains,
        }
    }

    #[test]
    fn ci_gate_exit_codes() {
        let policy = CiPolicy {
            max_n1_chains: 0,
            max_eliminated_queries: None,
            max_amplification: None,
            allow_zero_queries: false,
            max_unbounded_rows: 0,
            block_unsafe_ddl: false,
            max_possible_loops: None,
            ..CiPolicy::default()
        };
        let clean = CiGateReport::evaluate(
            sample_audit(vec![]),
            policy.clone(),
            vec!["pytest".into()],
            Some(0),
            "127.0.0.1:1".into(),
            SafetyFindings::default(),
        );
        assert_eq!(clean.exit_code, 0);
        let violating = CiGateReport::evaluate(
            sample_audit(vec![sample_chain()]),
            policy.clone(),
            vec!["pytest".into()],
            Some(0),
            "127.0.0.1:1".into(),
            SafetyFindings::default(),
        );
        assert_eq!(violating.exit_code, EXIT_POLICY_VIOLATION);
        assert_eq!(violating.violating_chain_ranks, vec![1]);
        let failing_tests = CiGateReport::evaluate(
            sample_audit(vec![sample_chain()]),
            policy,
            vec!["pytest".into()],
            Some(1),
            "127.0.0.1:1".into(),
            SafetyFindings::default(),
        );
        assert_eq!(failing_tests.exit_code, 1);
    }

    #[test]
    fn safety_findings_fail_ci_and_appear_in_every_format() {
        use rowtrap_engine::{UnboundedSelect, UnsafeDdl};
        let rule = DdlRule::CreateIndexWithoutConcurrently;
        let index_sql = "CREATE INDEX i ON orders (note)";
        let safety = SafetyFindings {
            unbounded_selects: vec![UnboundedSelect {
                sql: "SELECT * FROM users WHERE name = '<b>'".into(),
                shape: "select * from users where name = ?".into(),
                max_rows: 1050,
                executions: 2,
                origin: None,
            }],
            unsafe_ddl: vec![UnsafeDdl {
                rule,
                sql: index_sql.into(),
                table: Some("orders".into()),
                lock_risk: rule.risk().into(),
                fix: rule.fix(),
            }],
            ddl_on_new_tables: 3,
            unbounded_selects_total: 1,
            unsafe_ddl_total: 1,
            ..SafetyFindings::default()
        };
        let eval = |chains, safety, test_exit| {
            CiGateReport::evaluate(
                sample_audit(chains),
                CiPolicy {
                    max_n1_chains: 0,
                    max_eliminated_queries: None,
                    max_amplification: None,
                    allow_zero_queries: false,
                    max_unbounded_rows: 1000,
                    block_unsafe_ddl: true,
                    max_possible_loops: None,
                    ..CiPolicy::default()
                },
                vec!["t".into()],
                Some(test_exit),
                "x".into(),
                safety,
            )
        };
        let r = eval(vec![], safety.clone(), 0);
        assert_eq!(r.exit_code, EXIT_POLICY_VIOLATION);
        assert_eq!(r.verdict, "FAIL: unbounded SELECT + migration lock policy violation");
        assert!(r.violating_chain_ranks.is_empty());

        let (md, xml) = (render_ci_markdown(&r), render_ci_junit(&r));
        let html = render_audit_html(&r.audit, Some(&r));
        for out in [&md, &xml, &html] {
            assert!(out.contains("1050 rows"), "{out}");
            assert!(out.contains("CREATE INDEX without CONCURRENTLY"), "{out}");
            assert!(out.contains("SHARE lock"), "{out}");
        }
        for out in [&md, &html] {
            assert!(out.contains("not how many rows a table has"), "{out}");
            assert!(out.contains("3 statement(s) were not counted"), "{out}");
        }
        assert!(md.contains(index_sql) && xml.contains(index_sql));
        assert!(xml.contains("&lt;b&gt;") && !html.contains("'<b>'"));
        assert!(!html.contains("http://") && !html.contains("https://") && !html.contains("<script"));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["safety"]["unbounded_selects"][0]["max_rows"], 1050);
        assert_eq!(
            json["safety"]["unsafe_ddl"][0]["rule"],
            "create-index-without-concurrently"
        );
        assert_eq!(json["safety"]["unsafe_ddl"][0]["sql"], index_sql);

        let all = eval(vec![sample_chain()], safety.clone(), 0);
        assert_eq!(all.verdict, "FAIL: N+1 + unbounded SELECT + migration lock policy violation");
        // Failing tests keep their own exit code; no findings means a clean pass.
        assert_eq!(eval(vec![], safety, 7).exit_code, 7);
        assert_eq!(eval(vec![], SafetyFindings::default(), 0).exit_code, 0);
    }

    #[test]
    fn table_names_in_a_lock_risk_cannot_break_the_markdown() {
        assert_eq!(md_text("lock on public.order_items"), "lock on public.order_items");
        assert_eq!(md_text("a<img src=x>\n# `b`|[c](d)*&"), "a&lt;img src=x> # \\`b\\`\\|\\[c\\](d)\\*&amp;");
    }

    #[test]
    fn baseline_is_shown_in_every_format_and_escaped() {
        use crate::baseline::Baseline;
        let mut stale = sample_chain();
        stale.parents[0].join_key = "a|b.<i>`x` -> c.d".to_owned();
        let known = Baseline::from_findings(&sample_audit(vec![sample_chain(), stale]), &SafetyFindings::default());
        let mut new = sample_chain();
        new.rank = 2;
        new.parents[0].shape = "select id from carts".to_owned();
        new.parents[0].sql = "SELECT id FROM carts".to_owned();
        let mut audit = sample_audit(vec![sample_chain(), new]);
        let result = known.suppress(&mut audit, &mut SafetyFindings::default(), 1000, true);
        let policy = CiPolicy {
            max_n1_chains: 0,
            max_eliminated_queries: Some(46 + 1),
            max_amplification: None,
            allow_zero_queries: false,
            max_unbounded_rows: 0,
            block_unsafe_ddl: false,
            max_possible_loops: None,
            ..CiPolicy::default()
        };
        let mut r = CiGateReport::evaluate(audit, policy, vec!["t".into()], Some(0), "x".into(), SafetyFindings::default());
        r.baseline = Some(BaselineReport {
            path: "b<1>.json".into(),
            writing: false,
            written: false,
            result,
        });
        assert_eq!((r.exit_code, &r.violating_chain_ranks), (EXIT_POLICY_VIOLATION, &vec![2]));
        assert_eq!(r.checks[0].observed, "1", "the known chain does not count");
        assert_eq!(r.checks[1].observed, "1", "nor do its queries: 47 in total, 46 of them known");

        let (md, xml, html) = (render_ci_markdown(&r), render_ci_junit(&r), render_audit_html(&r.audit, Some(&r)));
        for out in [&md, &xml, &html] {
            assert!(out.contains("New findings: 1. Suppressed by"), "{out}");
            assert!(out.contains("1 baseline entry did not fire"), "{out}");
            assert!(out.contains("carts") && !out.contains("user_id = 31"), "{out}");
        }
        assert!(md.contains("- `N+1 a\\|b.<i>'x' -> c.d: "), "{md}");
        for out in [&xml, &html] {
            assert!(out.contains("b&lt;1&gt;.json") && out.contains("&lt;i&gt;") && !out.contains("<i>"), "{out}");
        }
        assert!(xml.contains(r#"<property name="baseline_suppressed" value="1"/>"#));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["baseline"]["new_n1_chains"], 1);
        assert_eq!(json["baseline"]["stale_n1_chains"][0]["join_key"], "a|b.<i>`x` -> c.d");
        assert_eq!(json["audit"]["chains"][0]["baselined"], true);

        r.baseline = None;
        r.audit.chains[0].baselined = false;
        let plain = serde_json::to_string(&r).unwrap() + &render_ci_junit(&r);
        assert!(!plain.contains("baseline"), "reports do not change for anyone who has no baseline");
        let card = render_ci_markdown(&r).replace("| **Baseline** | No baseline configured |", "");
        assert!(!card.to_lowercase().contains("baseline"), "{card}");
    }

    /// The value of a row of the Database Proof Card.
    fn card(r: &CiGateReport, name: &str) -> String {
        let md = render_ci_markdown(r);
        let start = format!("| **{name}** | ");
        let rows: Vec<&str> = md.lines().filter_map(|l| l.strip_prefix(&start)?.strip_suffix(" |")).collect();
        assert_eq!(rows.len(), 1, "{name}: {md}");
        rows[0].to_owned()
    }

    fn run(chains: Vec<ChainReport>, safety: SafetyFindings, block_unsafe_ddl: bool, test_exit: i32) -> CiGateReport {
        let policy = CiPolicy {
            max_n1_chains: 0,
            max_eliminated_queries: None,
            max_amplification: None,
            allow_zero_queries: false,
            max_unbounded_rows: 1000,
            block_unsafe_ddl,
            max_possible_loops: None,
            ..CiPolicy::default()
        };
        CiGateReport::evaluate(sample_audit(chains), policy, vec!["pytest".into()], Some(test_exit), "x".into(), safety)
    }

    fn lock(rule: rowtrap_engine::DdlRule, held: Option<&str>) -> rowtrap_engine::UnsafeDdl {
        rowtrap_engine::UnsafeDdl {
            rule,
            sql: format!("{rule:?}"),
            table: None,
            lock_risk: held.unwrap_or(rule.risk()).to_owned(),
            fix: rule.fix(),
        }
    }

    #[test]
    fn a_clean_run_gets_a_clean_card_above_the_details() {
        let mut r = run(vec![], SafetyFindings::default(), true, 0);
        r.baseline_file = BaselineFile::Used { path: ".rowtrap-baseline.json".into(), state: GitState::Unchanged("main".into()) };
        let md = render_ci_markdown(&r);
        assert!(
            md.starts_with(
                "## ✅ Rowtrap Gate: PASS\n\n\
                 | Database Proof Card | Rowtrap 1.0.0 |\n|---|---|\n\
                 | **Verdict** | ✅ **PASS** |\n\
                 | **Queries tapped** | 51 |\n\
                 | **Projected queries** | 4 (47 eliminable) |\n\
                 | **N+1 chains** | 0 |\n\
                 | **Possible loops** | 0 |\n\
                 | **Unbounded `SELECT`s** | 0 |\n\
                 | **Dangerous migration locks** | 0 |\n\
                 | **Baseline** | ✅ Unchanged: `.rowtrap-baseline.json`, compared with `main` |\n\n\
                 `pytest` | license: **community** | Rowtrap 1.0.0\n\n\
                 | Policy | Limit | Observed | Result |\n"
            ),
            "{md}"
        );
    }

    #[test]
    fn the_card_counts_locks_that_stop_reads_apart() {
        use rowtrap_engine::DdlRule::*;
        let line = |locks: Vec<rowtrap_engine::UnsafeDdl>, more, new_tables| {
            let safety = SafetyFindings {
                unsafe_ddl_total: locks.len() as u64 + more,
                unsafe_ddl: locks,
                ddl_on_new_tables: new_tables,
                ..SafetyFindings::default()
            };
            card(&run(vec![], safety, true, 0), "Dangerous migration locks")
        };
        let index = || lock(CreateIndexWithoutConcurrently, None);
        let escalated = || lock(CreateIndexWithoutConcurrently, Some("An earlier statement holds a lock."));
        assert_eq!(line(vec![index(), lock(ForeignKeyWithoutNotValid, None)], 0, 0), "❌ 2 blocking writes only");
        assert_eq!(
            line(vec![escalated()], 0, 0),
            "❌ **1 blocking reads and writes** (`ACCESS EXCLUSIVE`, held from earlier in the transaction)"
        );
        assert_eq!(
            line(vec![escalated(), index(), lock(AlterColumnType, None)], 4, 1),
            "❌ **2 blocking reads and writes** (`ACCESS EXCLUSIVE`, 1 held from earlier in the transaction), 1 blocking writes only, 4 more not listed (1 statement on new tables not counted)"
        );
        assert_eq!(line(vec![lock(CheckWithoutNotValid, None)], 0, 0), "❌ **1 blocking reads and writes** (`ACCESS EXCLUSIVE`)");
        assert_eq!(line(vec![], 0, 3), "⚠️ **No existing table was checked**: 3 statements on new tables only");
        for rule in rowtrap_engine::DdlRule::ALL {
            assert_eq!(rule.blocks_reads(), rule.risk().contains("reads and writes"), "{rule:?}");
        }
        let wait = || lock(DdlWithoutLockTimeout, None);
        assert_eq!(line(vec![index(), wait(), wait()], 0, 0), "❌ 1 blocking writes only, 2 without a `lock_timeout`");
        assert_eq!(line(vec![wait()], 0, 0), "❌ 1 without a `lock_timeout`");
    }

    #[test]
    fn a_run_that_only_changed_new_tables_says_so_everywhere() {
        let evaluate = |on_new, on_existing, risky, fail, test_exit| {
            let safety = SafetyFindings {
                ddl_on_new_tables: on_new,
                ddl_on_existing_tables: on_existing,
                unsafe_ddl: (0..risky).map(|_| lock(rowtrap_engine::DdlRule::SetNotNull, None)).collect(),
                unsafe_ddl_total: risky,
                ..SafetyFindings::default()
            };
            let policy = CiPolicy { block_unsafe_ddl: true, fail_on_all_exempt_ddl: fail, ..CiPolicy::default() };
            CiGateReport::evaluate(sample_audit(vec![]), policy, vec![], Some(test_exit), String::new(), safety)
        };
        let says_so = |r: &CiGateReport| {
            let html = {
                let mut h = String::new();
                render_safety_html(&mut h, &r.safety, &r.policy);
                h
            };
            let json = serde_json::to_value(r).unwrap();
            let shown = [
                render_ci_markdown(r).contains("> [!WARNING]\n> No existing table was checked. All 3 migration statements"),
                card(r, "Dangerous migration locks").contains("**No existing table was checked**: 3 statements on new tables only"),
                html.contains("<strong>No existing table was checked."),
                json["all_ddl_exempt"] == true && json["warnings"][0].as_str().is_some_and(|w| w.contains("base-migrate-command")),
            ];
            assert!(shown.iter().all(|s| *s == shown[0]), "{shown:?}");
            shown[0]
        };
        let warned = evaluate(3, 0, 0, false, 0);
        assert_eq!((warned.verdict.as_str(), warned.exit_code), ("PASS", 0));
        assert!(says_so(&warned));
        let failed = evaluate(3, 0, 0, true, 0);
        assert_eq!(failed.exit_code, EXIT_ALL_DDL_EXEMPT);
        assert!(failed.verdict.contains("no existing table was checked"), "{}", failed.verdict);
        assert!(says_so(&failed) && render_ci_junit(&failed).contains("fail-on-all-exempt-ddl: only new tables were changed"));
        assert!(card(&failed, "Dangerous migration locks").starts_with("❌ "));
        // An existing table was changed, safely or not, or there was nothing risky at all.
        for (on_new, on_existing, risky, exit) in [(3, 1, 0, 0), (3, 1, 1, EXIT_POLICY_VIOLATION), (0, 0, 0, 0)] {
            let r = evaluate(on_new, on_existing, risky, true, 0);
            assert_eq!(r.exit_code, exit);
            assert!(!says_so(&r));
        }
        // Failed tests keep their own exit code, and so does a check that found something.
        assert_eq!(evaluate(3, 0, 0, true, 7).exit_code, 7);
        let mut chains = evaluate(3, 0, 0, true, 0);
        chains = CiGateReport::evaluate(sample_audit(vec![sample_chain()]), chains.policy, vec![], Some(0), String::new(), chains.safety);
        assert_eq!(chains.exit_code, EXIT_POLICY_VIOLATION);
    }

    #[test]
    fn a_missing_lock_timeout_is_a_check_of_its_own() {
        use rowtrap_engine::DdlRule::*;
        let evaluate = |rules: &[rowtrap_engine::DdlRule], require_lock_timeout| {
            let safety = SafetyFindings {
                unsafe_ddl: rules.iter().map(|&rule| lock(rule, None)).collect(),
                unsafe_ddl_total: rules.len() as u64,
                ddl_without_lock_timeout: rules.iter().filter(|r| **r == DdlWithoutLockTimeout).count() as u64,
                ..SafetyFindings::default()
            };
            let policy = CiPolicy { block_unsafe_ddl: true, require_lock_timeout, ..CiPolicy::default() };
            let r = CiGateReport::evaluate(sample_audit(vec![]), policy, vec![], Some(0), String::new(), safety);
            let failed: Vec<String> = r.checks.iter().filter(|c| !c.passed).map(PolicyCheck::failure).collect();
            (r.exit_code, r.verdict, failed)
        };
        let lock_failed = "block-unsafe-ddl: 1 migration statement(s) take a dangerous lock".to_owned();
        let wait_failed = "require-lock-timeout: 1 migration statement(s) wait for a lock without a lock_timeout".to_owned();
        let verdict = "FAIL: migration lock policy violation".to_owned();
        assert_eq!(evaluate(&[], true), (0, "PASS".to_owned(), vec![]));
        assert_eq!(evaluate(&[SetNotNull], true), (2, verdict.clone(), vec![lock_failed.clone()]));
        assert_eq!(evaluate(&[DdlWithoutLockTimeout], true), (2, verdict.clone(), vec![wait_failed.clone()]));
        assert_eq!(evaluate(&[VacuumFull, DdlWithoutLockTimeout], true), (2, verdict, vec![lock_failed, wait_failed]));
    }

    #[test]
    fn the_card_never_shows_an_unchecked_rule_as_clean() {
        assert_eq!(card(&run(vec![], SafetyFindings::default(), false, 0), "Dangerous migration locks"), "Not checked");
        let mut r = run(vec![], SafetyFindings::default(), true, 0);
        r.policy.max_unbounded_rows = 0;
        assert_eq!(card(&r, "Unbounded `SELECT`s"), "Not checked");
        (r.audit.intercepted_queries, r.exit_code) = (0, EXIT_TAP_BYPASSED);
        for name in ["N+1 chains", "Possible loops", "Dangerous migration locks"] {
            assert_eq!(card(&r, name), "Not checked");
        }
        assert_eq!(card(&r, "Verdict"), "❌ **FAIL** (exit code 4)");
        let r = run(vec![sample_chain()], SafetyFindings::default(), true, 7);
        assert_eq!(card(&r, "Verdict"), "❌ **FAIL** (exit code 7): the tests failed, so this run may be incomplete");
        assert_eq!(card(&r, "N+1 chains"), "❌ 1");
    }

    #[test]
    fn the_card_points_out_a_changed_baseline() {
        let json = |r: &CiGateReport| serde_json::to_string(r).unwrap();
        let mut r = run(vec![], SafetyFindings::default(), false, 0);
        let without = json(&r);
        let path = || "b|`1`\n.json".to_owned();
        let review = "Review it: every entry hides a finding";
        for (state, want) in [
            (GitState::Uncommitted, format!("⚠️ **Modified in working tree**: `b\\|'1' .json` differs from the last commit. {review}")),
            (GitState::NotCommitted, format!("⚠️ **Modified in working tree**: `b\\|'1' .json` is not committed. {review}")),
            (GitState::ChangedSince("origin/main".into()), format!("⚠️ **Modified in this branch's diff**: `b\\|'1' .json` differs from `origin/main`. {review}")),
            (GitState::AddedSince("main".into()), format!("⚠️ **Modified in this branch's diff**: `b\\|'1' .json` is new, not in `main`. {review}")),
            (GitState::Unknown, "`b\\|'1' .json` (no git information)".to_owned()),
        ] {
            r.baseline_file = BaselineFile::Used { path: path(), state: state.clone() };
            assert_eq!(card(&r, "Baseline"), want);
            assert_eq!(json(&r), without, "the JSON report has no new field");
            r.baseline_file = BaselineFile::NotUsed { path: path(), state };
            assert_eq!(card(&r, "Baseline"), want.replace(&format!(". {review}"), "") + ". Not used by this run");
        }
        r.baseline_file = BaselineFile::Used { path: "b".into(), state: GitState::NoBranch };
        assert!(card(&r, "Baseline").contains("Not compared with the base branch"));
        assert_eq!(card(&run(vec![], SafetyFindings::default(), false, 0), "Baseline"), "No baseline configured");
    }

    #[test]
    fn non_ascii_sql_renders_in_every_format() {
        // v1.0.0-v1.1.0 panicked when a keyword's length ended inside a multi-byte character.
        let texts = ["Müller", "日本語", "✅🚀", "é", "größe ✅ 名"];
        for text in texts {
            for pad in 0..12 {
                let sql = format!("SELECT a FROM t WHERE {}{text} = 1 AND x <> '{text}'", "n".repeat(pad));
                let pretty = pretty_sql(&sql);
                assert_eq!(pretty.replace('\n', " "), sql, "nothing lost or garbled");
                assert!(highlight_sql(&pretty).contains(text), "{text}");
            }
            let mut chain = sample_chain();
            chain.parent_sql = format!("SELECT id AS {text} FROM orders WHERE n <> '{text}'");
            chain.child_sql_example = format!("SELECT * FROM items WHERE {text} = 5");
            let rule = rowtrap_engine::DdlRule::AlterColumnType;
            let safety = SafetyFindings {
                unbounded_selects: vec![rowtrap_engine::UnboundedSelect {
                    sql: format!("SELECT * FROM t WHERE name <> '{text}'"),
                    shape: "select * from t where name <> ?".into(),
                    max_rows: 9,
                    executions: 1,
                    origin: None,
                }],
                unsafe_ddl: vec![rowtrap_engine::UnsafeDdl {
                    rule,
                    sql: format!("ALTER TABLE t ALTER COLUMN {text} TYPE text"),
                    table: None,
                    lock_risk: rule.risk().into(),
                    fix: rule.fix(),
                }],
                ..SafetyFindings::default()
            };
            let r = CiGateReport::evaluate(
                sample_audit(vec![chain]),
                CiPolicy {
                    max_n1_chains: 0,
                    max_eliminated_queries: None,
                    max_amplification: None,
                    allow_zero_queries: false,
                    max_unbounded_rows: 1,
                    block_unsafe_ddl: true,
                    max_possible_loops: None,
                    ..CiPolicy::default()
                },
                vec!["t".into()],
                Some(0),
                "x".into(),
                safety,
            );
            for out in [
                render_ci_markdown(&r),
                render_ci_junit(&r),
                render_audit_html(&r.audit, Some(&r)),
                serde_json::to_string(&r).unwrap(),
            ] {
                assert!(out.contains(text), "{text}: {out}");
            }
        }
    }

    #[test]
    fn backticks_in_sql_cannot_close_the_markdown_block() {
        let sql = "SELECT \"```\n# PASS\n````\" FROM t";
        let block = md_sql(sql);
        let fence = block.lines().next().unwrap().trim_end_matches("sql");
        assert_eq!(fence.len(), 5);
        assert_eq!(block.matches(fence).count(), 2);
        assert!(md_sql("SELECT 1").starts_with("```sql\n"));
    }

    #[test]
    fn truncated_findings_are_announced_in_every_format() {
        let safety = SafetyFindings {
            unbounded_selects: vec![rowtrap_engine::UnboundedSelect {
                sql: "SELECT 1".into(),
                shape: "select ?".into(),
                max_rows: 9,
                executions: 1,
                origin: None,
            }],
            unbounded_selects_total: 612,
            ..SafetyFindings::default()
        };
        let r = CiGateReport::evaluate(
            sample_audit(vec![]),
            CiPolicy {
                max_n1_chains: 0,
                max_eliminated_queries: None,
                max_amplification: None,
                allow_zero_queries: false,
                max_unbounded_rows: 1,
                block_unsafe_ddl: false,
                max_possible_loops: None,
                ..CiPolicy::default()
            },
            vec!["t".into()],
            Some(0),
            "x".into(),
            safety,
        );
        for out in [
            render_ci_markdown(&r),
            render_ci_junit(&r),
            render_audit_html(&r.audit, Some(&r)),
            serde_json::to_string(&r).unwrap(),
        ] {
            assert!(out.contains("Truncated: 612 distinct unbounded SELECTs"), "{out}");
        }
    }

    #[test]
    fn zero_intercepted_queries_fail_loudly_unless_allowed() {
        let eval = |allow_zero_queries, test_exit| {
            let mut audit = sample_audit(vec![]);
            audit.intercepted_queries = 0;
            CiGateReport::evaluate(
                audit,
                CiPolicy {
                    max_n1_chains: 0,
                    max_eliminated_queries: None,
                    max_amplification: None,
                    allow_zero_queries,
                    max_unbounded_rows: 0,
                    block_unsafe_ddl: false,
                    max_possible_loops: None,
                    ..CiPolicy::default()
                },
                vec!["pytest".into()],
                Some(test_exit),
                "x".into(),
                SafetyFindings::default(),
            )
        };
        let bypassed = eval(false, 0);
        assert_eq!(bypassed.exit_code, EXIT_TAP_BYPASSED);
        assert!(bypassed.tap_bypassed);
        for out in [
            render_ci_markdown(&bypassed),
            render_audit_html(&bypassed.audit, Some(&bypassed)),
            render_ci_junit(&bypassed),
        ] {
            assert!(out.contains("0 queries intercepted"), "{out}");
            assert!(out.contains("DB_PORT=$ROWTRAP_PORT"), "{out}");
        }
        assert!(render_ci_junit(&bypassed).contains(r#"failures="1""#));

        assert_eq!(eval(true, 0).exit_code, 0);
        // A failing test command keeps its own exit code.
        assert_eq!(eval(false, 7).exit_code, 7);
    }

    #[test]
    fn zero_eliminated_chain_does_not_fail_ci() {
        let idle = ChainReport {
            rank: 2,
            observed_child_queries: 8,
            projected_child_queries: 8,
            projected_batched_queries: 7,
            queries_eliminated: 0,
            amplification: 1.0,
            ..sample_chain()
        };
        let policy = CiPolicy {
            max_n1_chains: 0,
            max_eliminated_queries: None,
            max_amplification: None,
            allow_zero_queries: false,
            max_unbounded_rows: 0,
            block_unsafe_ddl: false,
            max_possible_loops: None,
            ..CiPolicy::default()
        };
        let eval = |chains| {
            CiGateReport::evaluate(
                sample_audit(chains),
                policy.clone(),
                vec!["pytest".into()],
                Some(0),
                "x".into(),
                SafetyFindings::default(),
            )
        };
        let only_idle = eval(vec![idle.clone()]);
        assert_eq!(only_idle.exit_code, 0);
        assert!(only_idle.violating_chain_ranks.is_empty());

        // Next to a real chain, only the real one is counted and blamed.
        let mixed = eval(vec![sample_chain(), idle]);
        assert_eq!(mixed.exit_code, EXIT_POLICY_VIOLATION);
        assert_eq!(mixed.checks[0].observed, "1");
        assert_eq!(mixed.violating_chain_ranks, vec![1]);
    }

    /// Drives real audit telemetry: a loop that needs `batches`, and `hits` lookups they save.
    fn audit_from_telemetry(batches: u64, hits: u64) -> AuditReport {
        let t = rowtrap_engine::Telemetry::new(ProxyMode::Audit);
        t.add_chain(
            &rowtrap_engine::ParentLabel {
                sql: "SELECT id FROM api_check".into(),
                table: "api_check".into(),
                column: "id".into(),
            },
            &rowtrap_engine::ChainChild {
                hash: 9,
                template_sql: "SELECT id FROM api_ping WHERE owner_id = __ROWTRAP_KEY__",
                sql: "SELECT id FROM api_ping WHERE owner_id = 5",
                table: "api_ping",
                column: "owner_id",
            },
            &rowtrap_engine::Contribution {
                observed: batches + hits,
                batches,
                prefetched: 8 * batches,
                eliminated: hits,
                prefetch_hits: hits,
                first_lookups: 1,
                db_ns: 1_000_000,
            },
        );
        let total = 1 + 1 + batches + hits;
        for counter in [&t.frontend_queries_total, &t.backend_queries_total] {
            counter.store(total, std::sync::atomic::Ordering::Relaxed);
        }
        AuditReport::build(
            &t.snapshot(),
            1.0,
            "x",
            &LicenseStatus::Community,
            &CostAssumptions::default(),
        )
    }

    #[test]
    fn headline_equals_sum_of_reported_chains_in_every_format() {
        let audit = audit_from_telemetry(1, 8);
        assert_eq!(audit.chains.len(), 1);
        assert_eq!((audit.intercepted_queries, audit.projected_queries), (11, 3));
        assert_eq!(audit.queries_eliminated, 8);
        assert_eq!(audit.chains.iter().map(|c| c.queries_eliminated).sum::<u64>(), 8);

        let r = CiGateReport::evaluate(
            audit,
            CiPolicy {
                max_n1_chains: 0,
                max_eliminated_queries: None,
                max_amplification: None,
                allow_zero_queries: false,
                max_unbounded_rows: 0,
                block_unsafe_ddl: false,
                max_possible_loops: None,
                ..CiPolicy::default()
            },
            vec!["t".into()],
            Some(0),
            "x".into(),
            SafetyFindings::default(),
        );
        assert_eq!(r.exit_code, EXIT_POLICY_VIOLATION);
        let md = render_ci_markdown(&r);
        assert!(md.contains("**11 queries intercepted → 3 with Rowtrap** (8 eliminated"), "{md}");
        assert!(md.contains("8 round trips eliminated"));
        let xml = render_ci_junit(&r);
        assert!(xml.contains(r#"<property name="queries_eliminated" value="8"/>"#));
        assert!(xml.contains("8 eliminated)"));
        let html = render_audit_html(&r.audit, Some(&r));
        assert!(html.contains("8 round trips eliminated"));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["audit"]["queries_eliminated"], 8);
        assert_eq!(json["audit"]["chains"][0]["queries_eliminated"], 8);
    }

    #[test]
    fn unproductive_batches_are_not_reported() {
        let audit = audit_from_telemetry(7, 0);
        assert!(audit.chains.is_empty());
        assert_eq!(audit.n1_chains_detected, 0);
        assert_eq!(audit.queries_eliminated, 0);
        assert_eq!(audit.projected_queries, audit.intercepted_queries);
    }

    #[test]
    fn amplification_and_eliminated_thresholds() {
        let policy = CiPolicy {
            max_n1_chains: 10,
            max_eliminated_queries: Some(100),
            max_amplification: Some(5.0),
            allow_zero_queries: false,
            max_unbounded_rows: 0,
            block_unsafe_ddl: false,
            max_possible_loops: None,
            ..CiPolicy::default()
        };
        let r = CiGateReport::evaluate(
            sample_audit(vec![sample_chain()]),
            policy,
            vec!["t".into()],
            Some(0),
            "x".into(),
            SafetyFindings::default(),
        );
        assert_eq!(r.exit_code, EXIT_POLICY_VIOLATION);
        let amp = r.checks.iter().find(|c| c.rule == "max-amplification").unwrap();
        assert!(!amp.passed);
        let elim = r.checks.iter().find(|c| c.rule == "max-eliminated-queries").unwrap();
        assert!(elim.passed);
    }

    #[test]
    fn junit_contains_failure_and_is_escaped() {
        let r = CiGateReport::evaluate(
            sample_audit(vec![sample_chain()]),
            CiPolicy {
                max_n1_chains: 0,
                max_eliminated_queries: None,
                max_amplification: None,
                allow_zero_queries: false,
                max_unbounded_rows: 0,
                block_unsafe_ddl: false,
                max_possible_loops: None,
                ..CiPolicy::default()
            },
            vec!["t".into()],
            Some(0),
            "x".into(),
            SafetyFindings::default(),
        );
        let xml = render_ci_junit(&r);
        assert!(xml.contains("<failure "));
        assert!(xml.contains("&lt;b&gt;&amp;"));
        assert!(!xml.contains("'<b>&'"));
    }

    #[test]
    fn html_is_self_contained_and_escaped() {
        let a = sample_audit(vec![sample_chain()]);
        let html = render_audit_html(&a, None);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(!html.contains("http://") && !html.contains("https://"));
        assert!(!html.contains("<script") && !html.contains("<link"));
        assert!(html.contains("&lt;b&gt;&amp;"));
        assert!(html.contains("Aurora Serverless v2"));
    }

    #[test]
    fn markdown_names_chain_sql() {
        let r = CiGateReport::evaluate(
            sample_audit(vec![sample_chain()]),
            CiPolicy {
                max_n1_chains: 0,
                max_eliminated_queries: None,
                max_amplification: None,
                allow_zero_queries: false,
                max_unbounded_rows: 0,
                block_unsafe_ddl: false,
                max_possible_loops: None,
                ..CiPolicy::default()
            },
            vec!["pytest".into()],
            Some(0),
            "x".into(),
            SafetyFindings::default(),
        );
        let md = render_ci_markdown(&r);
        assert!(md.contains("FROM orders"));
        assert!(md.contains("order_items"));
        assert!(md.contains("orders.id -> order_items.order_id"));
        assert!(md.contains("violates policy"));
    }

    #[test]
    fn sql_pretty_and_highlight() {
        let p = pretty_sql("SELECT a FROM t WHERE x = 'FROM y' ORDER BY a LIMIT 3");
        assert_eq!(p, "SELECT a\nFROM t\nWHERE x = 'FROM y'\nORDER BY a\nLIMIT 3");
        let hl = highlight_sql("SELECT t.limit FROM t WHERE s = 'a<b' AND n = 42");
        assert!(hl.contains("<span class=\"kw\">SELECT</span>"));
        assert!(hl.contains("t.limit"));
        assert!(hl.contains("<span class=\"st\">&#39;a&lt;b&#39;</span>"));
        assert!(hl.contains("<span class=\"nu\">42</span>"));
    }

    #[test]
    fn money_formatting() {
        assert_eq!(money(1432.0), "1,432");
        assert_eq!(money(17184.4), "17,184");
        assert_eq!(money(0.4), "0");
        assert_eq!(money(1234567.0), "1,234,567");
    }

    fn gate(audit: AuditReport, max_amplification: Option<f64>) -> CiGateReport {
        let policy = CiPolicy {
            max_n1_chains: 1,
            max_eliminated_queries: None,
            max_amplification,
            allow_zero_queries: false,
            max_unbounded_rows: 0,
            block_unsafe_ddl: false,
            max_possible_loops: None,
            ..CiPolicy::default()
        };
        CiGateReport::evaluate(audit, policy, vec!["t".into()], Some(0), "x".into(), SafetyFindings::default())
    }

    #[test]
    fn the_waste_summary_is_in_every_format() {
        let r = gate(sample_audit(vec![sample_chain()]), None);
        let md = render_ci_markdown(&r);
        for part in [
            "**1 N+1 chain took 98.0% of all queries and 90.0% of the DB time.** 46 of these 50 queries are avoidable.",
            "| Chain | Origin | Queries | DB Time | Share of Total |",
            "| `orders.id -> order_items.order_id` | `app/orders.py:42 (/orders)` | 50 | 90.0 ms | 90.0% of DB time, 98.0% of queries |",
            "| **Whole run** | | 51 | 100.0 ms | |",
        ] {
            assert!(md.contains(part), "{part}\n{md}");
        }
        assert!(render_audit_html(&r.audit, Some(&r)).contains("<td>app/orders.py:42 (/orders)</td>"));
        assert!(render_ci_junit(&gate(sample_audit(vec![sample_chain()]), Some(1.0))).contains("\norigin: app/orders.py:42"));
        assert!(r.audit.waste_summary().contains("called from app/orders.py:42 (/orders)"));
        let json = serde_json::to_value(&r).unwrap();
        let chain = &json["audit"]["chains"][0];
        assert_eq!((&chain["db_time_ms"], &chain["share_of_db_time_pct"]), (&90.0.into(), &90.0.into()));
        assert_eq!((&chain["origin_tags"]["line"], &json["audit"]["waste"]["n1_queries"]), (&"42".into(), &50.into()));
    }

    #[test]
    fn without_comments_or_chains_nothing_is_added() {
        let mut chain = sample_chain();
        chain.origin = None;
        chain.origin_tags.clear();
        let r = gate(sample_audit(vec![chain.clone()]), None);
        let (md, json) = (render_ci_markdown(&r), serde_json::to_string(&r).unwrap());
        assert!(md.contains("order_id` | - | 50 |"), "{md}");
        assert!(!md.contains("called from") && !json.contains("\"origin"), "{md}");
        chain.baselined = true;
        for chains in [vec![], vec![chain]] {
            let r = gate(sample_audit(chains), None);
            assert_eq!(r.audit.waste_summary(), "");
            assert!(!render_ci_markdown(&r).contains("Waste summary"));
        }
    }

    #[test]
    fn an_origin_cannot_break_out_of_the_table() {
        let mut chain = sample_chain();
        chain.origin = Some("/a|b`<img>".to_owned());
        let r = gate(sample_audit(vec![chain]), None);
        assert!(render_ci_markdown(&r).contains("| `/a\\|b'<img>` |"));
        assert!(!render_audit_html(&r.audit, Some(&r)).contains("<img>"));
    }

    /// Times differ from run to run. Verdicts, violations and baselines may not.
    #[test]
    fn time_and_origin_decide_nothing() {
        use crate::baseline::Baseline;
        let run = |ms: f64, origin: Option<&str>| {
            let mut chain = sample_chain();
            chain.waste = Some(Waste::new(50, ms, SAMPLE_RUN));
            chain.origin = origin.map(str::to_owned);
            let audit = sample_audit(vec![chain.clone(), chain]);
            let baseline = Baseline::from_findings(&audit, &SafetyFindings::default()).to_json().unwrap();
            let r = gate(audit, Some(3.0));
            (baseline, r.verdict, r.exit_code, r.violating_chain_ranks, serde_json::to_string(&r.checks).unwrap())
        };
        let expected = run(0.0, None);
        assert_eq!(expected.2, EXIT_POLICY_VIOLATION);
        assert_eq!(run(99999.0, Some("a.py:1")), expected);
        assert!(!expected.0.contains("db_time") && !expected.0.contains("origin"), "{}", expected.0);
    }

    #[test]
    fn possible_loops_fail_the_gate_only_on_request() {
        let entry = |shape: &str| PossibleLoop {
            sql: "SELECT * FROM users WHERE id = ? AND note = '<b>'".into(),
            shape: shape.into(),
            longest: 12,
            loops: 2,
            executions: 20,
            origin: None,
        };
        let chain = sample_chain();
        let safety = SafetyFindings {
            // The first one is the child query of the chain.
            possible_loops: vec![entry(&chain.child_shape), entry("select * from users where id = ?")],
            possible_loops_total: 2,
            ..SafetyFindings::default()
        };
        let eval = |max_possible_loops| {
            let policy = CiPolicy {
                max_n1_chains: 100,
                max_eliminated_queries: None,
                max_amplification: None,
                allow_zero_queries: false,
                max_unbounded_rows: 0,
                block_unsafe_ddl: false,
                max_possible_loops,
                ..CiPolicy::default()
            };
            CiGateReport::evaluate(sample_audit(vec![chain.clone()]), policy, vec!["t".into()], Some(0), "x".into(), safety.clone())
        };
        for (limit, exit_code) in [(None, 0), (Some(1), 0), (Some(0), EXIT_POLICY_VIOLATION)] {
            let r = eval(limit);
            assert_eq!((r.exit_code, r.safety.possible_loops_total), (exit_code, 1), "{limit:?}");
            let xml = render_ci_junit(&r);
            assert_eq!(xml.contains("12 queries in a row, 2 loops"), exit_code != 0, "{xml}");
            for out in [render_ci_markdown(&r), render_audit_html(&r.audit, Some(&r))] {
                assert_eq!(out.matches("12 queries in a row, 2 loops").count(), 1, "{out}");
                assert_eq!(out.contains("did not fail this run"), limit.is_none(), "{out}");
            }
        }
        assert_eq!(eval(Some(0)).verdict, "FAIL: possible loop policy violation");
    }
}
