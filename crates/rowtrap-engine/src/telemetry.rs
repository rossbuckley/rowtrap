use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use rowtrap_ast::fast_hash64;

use crate::control::ControlPlane;
use crate::lineage::{Contribution, MatchedParentRef, ParentLabel, Reattribution};
use crate::origin::{Origin, OriginTally};
use crate::redact::redact_sql;
use crate::shape::sql_shape;
use crate::waste::{ChainCost, RunCost, ns_to_ms, render_waste_summary};

/// Max characters of parent/child SQL retained per chain for reports (`--html-out`, `ci-gate`).
pub const REPORT_SQL_MAX_CHARS: usize = 4000;
/// Max characters of SQL shown per chain in the terminal ROI receipt.
const RECEIPT_SQL_MAX_CHARS: usize = 110;
/// Why the proxy cannot make every projected saving.
pub const ACROSS_CONNECTIONS_NOTE: &str = "spread over connections, which rowtrap proxy can't batch";
/// Child query shapes whose lookups are totalled, to count a query that fits two chains only once in
/// the waste headline. Beyond this, such a query counts in the headline once per chain. The chains and
/// the verdict don't change. Listed in the README.
const MAX_LOOKUP_TEMPLATES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    Proxy,
    Audit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationPolicy {
    Burst,
    TxOnly,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedChainSummary {
    /// Whitespace-normalized parent SQL (up to `REPORT_SQL_MAX_CHARS`).
    pub parent_sql: String,
    pub parent_table: String,
    pub parent_column: String,
    /// Normalized child template (`__ROWTRAP_KEY__` marks the per-row join key slot).
    pub child_template_sql: String,
    /// First observed concrete child SQL text for this chain.
    pub child_sql_example: String,
    pub child_table: String,
    pub child_column: String,
    pub observed_child_queries: u64,
    pub collapsed_batches: u64,
    pub prefetched_keys: u64,
    pub queries_eliminated: u64,
    /// Time the child queries waited for PostgreSQL (audit mode only).
    pub db_time_ms: f64,
    /// Where most of the child queries came from, if their SQL has comments that say so.
    #[serde(serialize_with = "origin_label", skip_serializing_if = "Option::is_none")]
    pub origin: Option<Arc<Origin>>,
    /// All lookups with this child query, however many chains count them: the hash of the query,
    /// their number and their time.
    #[serde(skip)]
    pub all_lookups: (u64, u64, f64),
    /// `observed_child_queries` as v1.2.0 counted it: see [`Self::policy_amplification`].
    #[serde(skip)]
    pub policy_observed: u64,
    /// Every distinct parent query of this chain that was an N+1 by itself (audit mode only).
    #[serde(skip)]
    pub parents: Vec<ChainParent>,
    /// Shape of the child query (audit mode only).
    #[serde(skip)]
    pub child_shape: String,
}

/// One parent query of a chain. Parents that only differ after their first 110 characters share a
/// chain, as long column lists often make them do, but they are different queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainParent {
    pub sql: String,
    /// The same query in every run, whatever its values: see [`sql_shape`].
    pub shape: String,
    pub table: String,
}

impl DetectedChainSummary {
    /// Child queries that Rowtrap would still send upstream for this chain
    /// (cold first miss + batched round trips) = observed - eliminated.
    pub fn projected_child_queries(&self) -> u64 {
        self.observed_child_queries
            .saturating_sub(self.queries_eliminated)
            .max(1)
    }

    /// N+1 amplification: child queries issued per child query Rowtrap would need
    /// (`observed / projected`). `1.0` means no redundant round trips.
    pub fn amplification(&self) -> f64 {
        (self.observed_child_queries as f64) / (self.projected_child_queries() as f64)
    }

    /// The amplification that `--max-amplification` is compared with. Up to v1.2.0, a chain on one
    /// connection was missing the first query of every loop after its first. Counting them lowers
    /// the ratio, and existing limits must not start to pass because of that.
    pub fn policy_amplification(&self) -> f64 {
        let projected = self.policy_observed.saturating_sub(self.queries_eliminated).max(1);
        (self.policy_observed as f64) / (projected as f64)
    }

    pub fn cost<'a>(&'a self, join_key: &'a str) -> ChainCost<'a> {
        ChainCost {
            join_key,
            origin: self.origin.as_ref().map(|o| o.label()),
            queries: self.observed_child_queries,
            avoidable: self.queries_eliminated,
            db_time_ms: self.db_time_ms,
            all_lookups: self.all_lookups,
        }
    }

    /// `authors.id -> books.author_id`
    pub fn join_key(&self) -> String {
        join_key(&self.parent_table, &self.parent_column, &self.child_table, &self.child_column)
    }
}

pub fn join_key(parent_table: &str, parent_column: &str, child_table: &str, child_column: &str) -> String {
    let parent = if parent_table.is_empty() { "parent" } else { parent_table };
    let child = if child_table.is_empty() { "child" } else { child_table };
    format!("{parent}.{parent_column} -> {child}.{child_column}")
}

pub(crate) fn origin_label<S: serde::Serializer>(origin: &Option<Arc<Origin>>, s: S) -> Result<S::Ok, S::Error> {
    origin.as_ref().map(|o| o.label()).serialize(s)
}

/// One chain in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainId {
    parent: u64,
    child: u64,
}

impl ChainId {
    pub(crate) fn of(parent: &ParentLabel, child_hash: u64) -> Self {
        Self::new(&parent.sql, &parent.column, child_hash)
    }

    pub(crate) fn new(parent_sql: &str, parent_column: &str, child_hash: u64) -> Self {
        Self { parent: chain_record_key(parent_sql, parent_column), child: child_hash }
    }
}

#[derive(Debug, Default)]
struct ChainRecord {
    parent_sql: String,
    parent_table: String,
    parent_column: String,
    child_template_sql: String,
    child_sql_example: String,
    child_table: String,
    child_column: String,
    /// Without `first_lookups`.
    observed_child_queries: u64,
    /// Lookups before the first batch of their loop: nobody can tell yet that there will be one.
    first_lookups: u64,
    db_ns: u64,
    origins: OriginTally,
    collapsed_batches: u64,
    prefetched_keys: u64,
    queries_eliminated: u64,
    /// The part of `queries_eliminated` that only shows when connections are looked at together.
    pooled_eliminated: u64,
    /// Child queries that asked for a key an earlier batch of this chain had already covered.
    prefetch_hits: u64,
    /// Bursts over several connections that make this chain a finding by themselves.
    pooled_bursts: u64,
    /// Parent shape -> that parent query (audit mode only).
    parents: BTreeMap<String, ParentRecord>,
    child_shape: String,
}

#[derive(Debug)]
struct ParentRecord {
    sql: String,
    table: String,
    prefetch_hits: u64,
    pooled_bursts: u64,
}

#[derive(Debug, Default)]
struct ChainLog {
    /// (parent, child) -> chain. The parent is identified by the start of its SQL.
    records: HashMap<ChainId, ChainRecord>,
    /// Number and time of the lookups for each child template. A lookup that fits two parents is in
    /// two chains, but only once in here.
    lookups: HashMap<u64, (u64, u64)>,
    /// Hash of the whole parent SQL -> its key in `records`, and its shape (audit mode only).
    parents: HashMap<u64, (u64, String)>,
}

impl ChainRecord {
    /// A chain is only an N+1 finding if batching it would have saved a round trip. Proxy mode
    /// saves them for real and does not project savings, so every batched chain counts there.
    fn is_actionable(&self, mode: ProxyMode) -> bool {
        mode == ProxyMode::Proxy
            || self.pooled_bursts > 0
            || (self.prefetch_hits > 0 && self.queries_eliminated > 0)
    }

    fn add(&mut self, amounts: &Contribution) {
        self.observed_child_queries += amounts.observed;
        self.collapsed_batches += amounts.batches;
        self.prefetched_keys += amounts.prefetched;
        self.queries_eliminated += amounts.eliminated;
        self.prefetch_hits += amounts.prefetch_hits;
        self.first_lookups += amounts.first_lookups;
        self.db_ns += amounts.db_ns;
    }

    fn subtract(&mut self, amounts: &Contribution) {
        for (total, amount) in [
            (&mut self.observed_child_queries, amounts.observed),
            (&mut self.collapsed_batches, amounts.batches),
            (&mut self.prefetched_keys, amounts.prefetched),
            (&mut self.queries_eliminated, amounts.eliminated),
            (&mut self.prefetch_hits, amounts.prefetch_hits),
            (&mut self.first_lookups, amounts.first_lookups),
            (&mut self.db_ns, amounts.db_ns),
        ] {
            *total = total.saturating_sub(amount);
        }
    }
}

impl ChainLog {
    /// The shape of a parent query, which is only computed once.
    fn parent_shape(&mut self, parent: &ParentLabel) -> String {
        let record_key = chain_record_key(&parent.sql, &parent.column);
        self.parents
            .entry(chain_parent_key(&parent.sql, &parent.column))
            .or_insert_with(|| (record_key, sql_shape(&parent.sql)))
            .1
            .clone()
    }
}

/// The child query of a chain.
#[derive(Debug, Clone, Copy)]
pub struct ChainChild<'a> {
    pub hash: u64,
    pub template_sql: &'a str,
    pub sql: &'a str,
    pub table: &'a str,
    pub column: &'a str,
}

/// Identity of one N+1 waterfall chain observed by the engine.
pub struct ChainBatchEvent<'a> {
    pub parent_sql: &'a str,
    pub parent_table: &'a str,
    pub parent_column: &'a str,
    pub child_hash: u64,
    pub child_template_sql: &'a str,
    pub child_sql: &'a str,
    pub child_table: &'a str,
    pub child_column: &'a str,
    pub batch_keys_len: u64,
    /// Set if this is the first batch of a loop and the lookup before it is still to be counted: the
    /// time that one took.
    pub first_lookup_ns: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationsSnapshot {
    pub passthrough_enabled: bool,
    pub passthrough_toggles_total: u64,
    pub draining: bool,
    pub inflight_turns: u64,
    pub drain_rejected_total: u64,
    pub quarantined_templates_total: u64,
    pub quarantined_templates: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HotPathStageBreakdownUs {
    pub frontend_decode_us: f64,
    pub ast_analyze_us: f64,
    pub buffer_lookup_us: f64,
    pub lineage_ingest_us: f64,
    pub upstream_exec_us: f64,
    pub frontend_write_us: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub mode: ProxyMode,
    pub active_connections: u64,
    pub total_connections: u64,
    pub frontend_queries_total: u64,
    pub backend_queries_total: u64,
    pub passthrough_queries_total: u64,
    pub batch_queries_total: u64,
    pub prefetched_keys_total: u64,
    pub micro_buffer_hits_total: u64,
    pub batch_served_queries_total: u64,
    pub negative_cache_hits_total: u64,
    /// Counts ONLY write/state-transition barriers that flushed a NON-EMPTY micro-buffer.
    pub mvcc_write_flushes: u64,
    /// Backwards-compatible alias of `mvcc_write_flushes`.
    pub invalidation_flushes_total: u64,
    /// Total write/DDL/transaction/state-transition barrier statements observed (empty or non-empty).
    pub barrier_events_total: u64,
    /// Non-empty micro-buffer flushes triggered by idle `--burst-gap-ms` boundary.
    pub burst_gap_flushes_total: u64,
    /// TCP Reno multiplicative decrease (`ssthresh` halving) events on under-utilized batch windows.
    pub ssthresh_demotions_total: u64,
    pub fail_closed_total: u64,
    /// Batches executed with an inlined `LIMIT <n>` literal (generic-plan-safe specialization).
    pub limit_specialized_batches_total: u64,
    /// Batch rewrite attempts skipped because the template is quarantined by the circuit breaker.
    pub quarantine_skips_total: u64,
    /// Current number of templates quarantined to fail-closed passthrough.
    pub quarantined_templates_total: u64,
    pub audit_would_be_backend_queries: u64,
    pub audit_chains_detected: usize,
    pub collapse_ratio: f64,
    pub query_reduction_pct: f64,
    pub stage_timings_us: HotPathStageBreakdownUs,
    /// Time all queries waited for PostgreSQL, added up over all connections (audit mode only).
    pub db_time_ms: f64,
    pub operations: OperationsSnapshot,
    /// Audit mode: projected savings that `rowtrap proxy` cannot make, because it batches the queries
    /// of one connection. Fixing the code saves them.
    pub eliminated_across_connections: u64,
    pub chains: Vec<DetectedChainSummary>,
}

pub struct Telemetry {
    mode: ProxyMode,
    redact_literals: bool,
    /// Clients that asked for TLS, were told it is not offered, and hung up.
    pub tls_refused_disconnects: AtomicU64,
    pub active_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub frontend_queries_total: AtomicU64,
    pub backend_queries_total: AtomicU64,
    pub passthrough_queries_total: AtomicU64,
    pub batch_queries_total: AtomicU64,
    pub prefetched_keys_total: AtomicU64,
    pub micro_buffer_hits_total: AtomicU64,
    pub batch_served_queries_total: AtomicU64,
    pub negative_cache_hits_total: AtomicU64,
    pub mvcc_write_flushes: AtomicU64,
    pub barrier_events_total: AtomicU64,
    pub burst_gap_flushes_total: AtomicU64,
    pub ssthresh_demotions_total: AtomicU64,
    pub fail_closed_total: AtomicU64,
    pub limit_specialized_batches_total: AtomicU64,
    pub quarantine_skips_total: AtomicU64,
    pub stage_frontend_decode_ns: AtomicU64,
    pub stage_ast_analyze_ns: AtomicU64,
    pub stage_buffer_lookup_ns: AtomicU64,
    pub stage_lineage_ingest_ns: AtomicU64,
    pub stage_upstream_exec_ns: AtomicU64,
    pub stage_frontend_write_ns: AtomicU64,
    pub db_wait_ns: AtomicU64,
    chains: Mutex<ChainLog>,
    /// Live production-operations state (passthrough kill-switch, drain, circuit breaker).
    pub control: ControlPlane,
}

impl MetricsSnapshot {
    fn waste_summary(&self) -> String {
        let keys: Vec<String> = self.chains.iter().map(DetectedChainSummary::join_key).collect();
        let costs: Vec<ChainCost<'_>> = self
            .chains
            .iter()
            .zip(&keys)
            .map(|(c, key)| c.cost(key))
            .collect();
        let run = RunCost { queries: self.frontend_queries_total, db_time_ms: self.db_time_ms };
        render_waste_summary(&costs, run)
    }
}

impl Telemetry {
    /// Telemetry that records chain SQL without its literal values.
    pub fn redacted(mode: ProxyMode) -> Self {
        Self {
            redact_literals: true,
            ..Self::new(mode)
        }
    }

    pub fn new(mode: ProxyMode) -> Self {
        Self {
            mode,
            redact_literals: false,
            tls_refused_disconnects: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            frontend_queries_total: AtomicU64::new(0),
            backend_queries_total: AtomicU64::new(0),
            passthrough_queries_total: AtomicU64::new(0),
            batch_queries_total: AtomicU64::new(0),
            prefetched_keys_total: AtomicU64::new(0),
            micro_buffer_hits_total: AtomicU64::new(0),
            batch_served_queries_total: AtomicU64::new(0),
            negative_cache_hits_total: AtomicU64::new(0),
            mvcc_write_flushes: AtomicU64::new(0),
            barrier_events_total: AtomicU64::new(0),
            burst_gap_flushes_total: AtomicU64::new(0),
            ssthresh_demotions_total: AtomicU64::new(0),
            fail_closed_total: AtomicU64::new(0),
            limit_specialized_batches_total: AtomicU64::new(0),
            quarantine_skips_total: AtomicU64::new(0),
            stage_frontend_decode_ns: AtomicU64::new(0),
            stage_ast_analyze_ns: AtomicU64::new(0),
            stage_buffer_lookup_ns: AtomicU64::new(0),
            stage_lineage_ingest_ns: AtomicU64::new(0),
            stage_upstream_exec_ns: AtomicU64::new(0),
            stage_frontend_write_ns: AtomicU64::new(0),
            db_wait_ns: AtomicU64::new(0),
            chains: Mutex::default(),
            control: ControlPlane::default(),
        }
    }

    pub fn mode(&self) -> ProxyMode {
        self.mode
    }

    pub fn reset(&self) {
        self.frontend_queries_total.store(0, Ordering::Relaxed);
        self.backend_queries_total.store(0, Ordering::Relaxed);
        self.passthrough_queries_total.store(0, Ordering::Relaxed);
        self.batch_queries_total.store(0, Ordering::Relaxed);
        self.prefetched_keys_total.store(0, Ordering::Relaxed);
        self.micro_buffer_hits_total.store(0, Ordering::Relaxed);
        self.batch_served_queries_total.store(0, Ordering::Relaxed);
        self.negative_cache_hits_total.store(0, Ordering::Relaxed);
        self.mvcc_write_flushes.store(0, Ordering::Relaxed);
        self.barrier_events_total.store(0, Ordering::Relaxed);
        self.burst_gap_flushes_total.store(0, Ordering::Relaxed);
        self.ssthresh_demotions_total.store(0, Ordering::Relaxed);
        self.fail_closed_total.store(0, Ordering::Relaxed);
        self.limit_specialized_batches_total.store(0, Ordering::Relaxed);
        self.quarantine_skips_total.store(0, Ordering::Relaxed);
        self.stage_frontend_decode_ns.store(0, Ordering::Relaxed);
        self.stage_ast_analyze_ns.store(0, Ordering::Relaxed);
        self.stage_buffer_lookup_ns.store(0, Ordering::Relaxed);
        self.stage_lineage_ingest_ns.store(0, Ordering::Relaxed);
        self.stage_upstream_exec_ns.store(0, Ordering::Relaxed);
        self.stage_frontend_write_ns.store(0, Ordering::Relaxed);
        self.db_wait_ns.store(0, Ordering::Relaxed);
        if let Ok(mut guard) = self.chains.lock() {
            *guard = ChainLog::default();
        }
    }

    /// SQL as it may be recorded: without values unless they were explicitly asked for.
    fn shown(&self, sql: &str) -> String {
        if self.redact_literals {
            truncate_sql(&redact_sql(sql), REPORT_SQL_MAX_CHARS)
        } else {
            truncate_sql(sql, REPORT_SQL_MAX_CHARS)
        }
    }

    /// Adds lookups of a burst that is spread over several connections. `first` is true for the
    /// call that makes the burst a finding.
    pub(crate) fn add_pooled(
        &self,
        parent: &ParentLabel,
        child: &ChainChild<'_>,
        amounts: &Contribution,
        first: bool,
    ) {
        let Ok(mut guard) = self.chains.lock() else {
            return;
        };
        let log = &mut *guard;
        let shape = log.parent_shape(parent);
        let rec = log
            .records
            .entry(ChainId::of(parent, child.hash))
            .or_insert_with(|| ChainRecord {
                parent_sql: self.shown(&parent.sql),
                parent_table: parent.table.to_string(),
                parent_column: parent.column.to_string(),
                child_template_sql: self.shown(child.template_sql),
                child_sql_example: self.shown(child.sql),
                child_table: child.table.to_owned(),
                child_column: child.column.to_owned(),
                ..ChainRecord::default()
            });
        rec.add(amounts);
        rec.pooled_eliminated += amounts.eliminated;
        rec.pooled_bursts += u64::from(first);
        let entry = rec.parents.entry(shape).or_insert_with(|| ParentRecord {
            sql: self.shown(&parent.sql),
            table: parent.table.to_string(),
            prefetch_hits: 0,
            pooled_bursts: 0,
        });
        entry.prefetch_hits += amounts.prefetch_hits;
        entry.pooled_bursts += u64::from(first);
        let child_shape = sql_shape(child.sql);
        if rec.child_shape.is_empty() || child_shape < rec.child_shape {
            rec.child_shape = child_shape;
        }
    }

    /// Takes back a burst that turned out to have a better parent.
    pub(crate) fn remove_pooled(&self, parent: &ParentLabel, child_hash: u64, amounts: &Contribution) {
        let Ok(mut guard) = self.chains.lock() else {
            return;
        };
        let log = &mut *guard;
        let shape = log.parent_shape(parent);
        if let Some(rec) = log.records.get_mut(&ChainId::of(parent, child_hash)) {
            rec.subtract(amounts);
            rec.pooled_eliminated = rec.pooled_eliminated.saturating_sub(amounts.eliminated);
            rec.pooled_bursts = rec.pooled_bursts.saturating_sub(1);
            if let Some(entry) = rec.parents.get_mut(&shape) {
                entry.prefetch_hits = entry.prefetch_hits.saturating_sub(amounts.prefetch_hits);
                entry.pooled_bursts = entry.pooled_bursts.saturating_sub(1);
            }
        }
    }

    /// Audit mode: moves what a burst has recorded so far to the parent that explains it better.
    pub(crate) fn reattribute(&self, m: &Reattribution) {
        let Ok(mut guard) = self.chains.lock() else {
            return;
        };
        let log = &mut *guard;
        let from_shape = log.parent_shape(&m.from);
        let to_shape = log.parent_shape(&m.to);
        let from_key = ChainId::of(&m.from, m.template_hash);
        let to_key = ChainId::of(&m.to, m.template_hash);
        let Some(from) = log.records.get_mut(&from_key) else {
            return;
        };
        from.subtract(&m.amounts);
        if let Some(entry) = from.parents.get_mut(&from_shape) {
            entry.prefetch_hits = entry.prefetch_hits.saturating_sub(m.amounts.prefetch_hits);
        }
        let moved = ChainRecord {
            parent_sql: self.shown(&m.to.sql),
            parent_table: m.to.table.to_string(),
            parent_column: m.to.column.to_string(),
            child_template_sql: from.child_template_sql.clone(),
            child_sql_example: from.child_sql_example.clone(),
            child_table: from.child_table.clone(),
            child_column: from.child_column.clone(),
            child_shape: from.child_shape.clone(),
            ..ChainRecord::default()
        };
        let to = log.records.entry(to_key).or_insert(moved);
        to.add(&m.amounts);
        let entry = to.parents.entry(to_shape).or_insert_with(|| ParentRecord {
            sql: self.shown(&m.to.sql),
            table: m.to.table.to_string(),
            prefetch_hits: 0,
            pooled_bursts: 0,
        });
        entry.prefetch_hits += m.amounts.prefetch_hits;
    }

    /// Returns the key that later hits for this parent query are recorded under.
    pub fn record_chain_batch(&self, ev: &ChainBatchEvent<'_>) -> u64 {
        let parent_key = chain_parent_key(ev.parent_sql, ev.parent_column);
        let record_key = chain_record_key(ev.parent_sql, ev.parent_column);
        if let Ok(mut guard) = self.chains.lock() {
            let log = &mut *guard;
            let entry = log
                .records
                .entry(ChainId { parent: record_key, child: ev.child_hash })
                .or_insert_with(|| ChainRecord {
                    parent_sql: self.shown(ev.parent_sql),
                    parent_table: ev.parent_table.to_owned(),
                    parent_column: ev.parent_column.to_owned(),
                    child_template_sql: self.shown(ev.child_template_sql),
                    child_sql_example: self.shown(ev.child_sql),
                    child_table: ev.child_table.to_owned(),
                    child_column: ev.child_column.to_owned(),
                    // The proxy opens later loops with a batch right away.
                    first_lookups: u64::from(self.mode == ProxyMode::Proxy),
                    ..ChainRecord::default()
                });
            if let (ProxyMode::Audit, Some(ns)) = (self.mode, ev.first_lookup_ns) {
                entry.first_lookups += 1;
                entry.db_ns += ns;
            }
            entry.observed_child_queries += 1;
            entry.collapsed_batches += 1;
            entry.prefetched_keys += ev.batch_keys_len;
            if self.mode == ProxyMode::Audit {
                let (_, shape) = log
                    .parents
                    .entry(parent_key)
                    .or_insert_with(|| (record_key, sql_shape(ev.parent_sql)));
                if !entry.parents.contains_key(shape) {
                    entry.parents.insert(
                        shape.clone(),
                        ParentRecord {
                            sql: self.shown(ev.parent_sql),
                            table: ev.parent_table.to_owned(),
                            prefetch_hits: 0,
                            pooled_bursts: 0,
                        },
                    );
                }
                // The smallest, not the first: which spelling of one query comes first can depend
                // on timing.
                let child_shape = sql_shape(ev.child_sql);
                if entry.child_shape.is_empty() || child_shape < entry.child_shape {
                    entry.child_shape = child_shape;
                }
            }
        }
        parent_key
    }

    /// Audit mode: a child query asked for a key that an earlier batch of this chain covered.
    /// Returns the chain, if there is one.
    pub fn record_prefetch_hit(&self, parent_key: u64, child_hash: u64) -> Option<ChainId> {
        if self.mode != ProxyMode::Audit {
            return None;
        }
        let mut guard = self.chains.lock().ok()?;
        let log = &mut *guard;
        let (record_key, shape) = log.parents.get(&parent_key)?;
        let id = ChainId { parent: *record_key, child: child_hash };
        let rec = log.records.get_mut(&id)?;
        rec.observed_child_queries += 1;
        rec.queries_eliminated += 1;
        rec.prefetch_hits += 1;
        if let Some(parent) = rec.parents.get_mut(shape) {
            parent.prefetch_hits += 1;
        }
        Some(id)
    }

    /// Audit mode: a child query repeated a key whose rows are still buffered. It adds to an
    /// existing chain's savings but is not, on its own, evidence of an N+1. Returns the chain, if
    /// there is one.
    pub fn record_repeat_hit(&self, parent: &MatchedParentRef, child_hash: u64) -> Option<ChainId> {
        if self.mode != ProxyMode::Audit {
            return None;
        }
        let id = ChainId::new(&parent.parent_sql, &parent.parent_col_name, child_hash);
        let mut guard = self.chains.lock().ok()?;
        let rec = guard.records.get_mut(&id)?;
        rec.observed_child_queries += 1;
        rec.queries_eliminated += 1;
        Some(id)
    }

    /// Audit mode: a query that asked for the key of a known parent has finished after `ns`. It has
    /// these child templates, and its connection counted it in this chain.
    pub(crate) fn finish_lookup(
        &self,
        child_hashes: &[u64],
        chain: Option<ChainId>,
        ns: u64,
        origin: Option<&Arc<Origin>>,
    ) {
        let Ok(mut log) = self.chains.lock() else {
            return;
        };
        for &hash in child_hashes {
            if log.lookups.len() < MAX_LOOKUP_TEMPLATES || log.lookups.contains_key(&hash) {
                let (count, total_ns) = log.lookups.entry(hash).or_default();
                *count += 1;
                *total_ns += ns;
            }
        }
        if let Some(rec) = chain.and_then(|id| log.records.get_mut(&id)) {
            rec.db_ns += ns;
            rec.origins.add(origin);
        }
    }

    /// Audit mode: a query that the pool counted in this chain has finished after `ns`.
    pub(crate) fn add_chain_time(&self, id: ChainId, ns: u64, origin: Option<&Arc<Origin>>) {
        self.finish_lookup(&[], Some(id), ns, origin);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let frontend = self.frontend_queries_total.load(Ordering::Relaxed);
        let backend = self.backend_queries_total.load(Ordering::Relaxed);

        let mut chains = Vec::new();
        let mut eliminated_across_connections = 0;
        if let Ok(guard) = self.chains.lock() {
            for (id, rec) in guard.records.iter().filter(|(_, rec)| rec.is_actionable(self.mode)) {
                eliminated_across_connections += rec.pooled_eliminated;
                let (lookups, lookups_ns) = guard.lookups.get(&id.child).copied().unwrap_or((u64::MAX, u64::MAX));
                chains.push(DetectedChainSummary {
                    parent_sql: rec.parent_sql.clone(),
                    parent_table: rec.parent_table.clone(),
                    parent_column: rec.parent_column.clone(),
                    child_template_sql: rec.child_template_sql.clone(),
                    child_sql_example: rec.child_sql_example.clone(),
                    child_table: rec.child_table.clone(),
                    child_column: rec.child_column.clone(),
                    observed_child_queries: rec.observed_child_queries + rec.first_lookups,
                    policy_observed: rec.observed_child_queries
                        + if rec.pooled_bursts > 0 { rec.first_lookups } else { rec.first_lookups.min(1) },
                    db_time_ms: ns_to_ms(rec.db_ns),
                    all_lookups: (id.child, lookups, ns_to_ms(lookups_ns)),
                    origin: rec.origins.most_common().cloned(),
                    collapsed_batches: rec.collapsed_batches,
                    prefetched_keys: rec.prefetched_keys,
                    queries_eliminated: rec.queries_eliminated,
                    parents: rec
                        .parents
                        .iter()
                        .filter(|(_, parent)| parent.prefetch_hits > 0 || parent.pooled_bursts > 0)
                        .map(|(shape, parent)| ChainParent {
                            sql: parent.sql.clone(),
                            shape: shape.clone(),
                            table: parent.table.clone(),
                        })
                        .collect(),
                    child_shape: rec.child_shape.clone(),
                });
            }
        }
        // The projected saving is exactly the sum of the chains reported alongside it.
        let eliminated_audit: u64 = chains.iter().map(|c| c.queries_eliminated).sum();

        let effective_backend = match self.mode {
            ProxyMode::Proxy => backend,
            ProxyMode::Audit => backend.saturating_sub(eliminated_audit),
        };

        let collapse_ratio = if effective_backend > 0 && frontend > 0 {
            (frontend as f64) / (effective_backend as f64)
        } else {
            1.0
        };
        let query_reduction_pct = if frontend > 0 && frontend >= effective_backend {
            ((frontend - effective_backend) as f64 / (frontend as f64)) * 100.0
        } else {
            0.0
        };

        // Audit mode: what costs the most time comes first. The proxy does not measure it.
        chains.sort_by(|a, b| {
            b.db_time_ms
                .total_cmp(&a.db_time_ms)
                .then(b.queries_eliminated.cmp(&a.queries_eliminated))
                .then(b.observed_child_queries.cmp(&a.observed_child_queries))
                .then_with(|| a.parent_sql.cmp(&b.parent_sql))
        });

        let mvcc_flushes = self.mvcc_write_flushes.load(Ordering::Relaxed);

        MetricsSnapshot {
            mode: self.mode,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            frontend_queries_total: frontend,
            backend_queries_total: backend,
            passthrough_queries_total: self.passthrough_queries_total.load(Ordering::Relaxed),
            batch_queries_total: self.batch_queries_total.load(Ordering::Relaxed),
            prefetched_keys_total: self.prefetched_keys_total.load(Ordering::Relaxed),
            micro_buffer_hits_total: self.micro_buffer_hits_total.load(Ordering::Relaxed),
            batch_served_queries_total: self.batch_served_queries_total.load(Ordering::Relaxed),
            negative_cache_hits_total: self.negative_cache_hits_total.load(Ordering::Relaxed),
            mvcc_write_flushes: mvcc_flushes,
            invalidation_flushes_total: mvcc_flushes,
            barrier_events_total: self.barrier_events_total.load(Ordering::Relaxed),
            burst_gap_flushes_total: self.burst_gap_flushes_total.load(Ordering::Relaxed),
            ssthresh_demotions_total: self.ssthresh_demotions_total.load(Ordering::Relaxed),
            fail_closed_total: self.fail_closed_total.load(Ordering::Relaxed),
            limit_specialized_batches_total: self
                .limit_specialized_batches_total
                .load(Ordering::Relaxed),
            quarantine_skips_total: self.quarantine_skips_total.load(Ordering::Relaxed),
            quarantined_templates_total: self.control.quarantined_templates_total(),
            audit_would_be_backend_queries: effective_backend,
            audit_chains_detected: chains.len(),
            collapse_ratio,
            query_reduction_pct,
            stage_timings_us: HotPathStageBreakdownUs {
                frontend_decode_us: self.stage_frontend_decode_ns.load(Ordering::Relaxed) as f64
                    / 1000.0,
                ast_analyze_us: self.stage_ast_analyze_ns.load(Ordering::Relaxed) as f64 / 1000.0,
                buffer_lookup_us: self.stage_buffer_lookup_ns.load(Ordering::Relaxed) as f64
                    / 1000.0,
                lineage_ingest_us: self.stage_lineage_ingest_ns.load(Ordering::Relaxed) as f64
                    / 1000.0,
                upstream_exec_us: self.stage_upstream_exec_ns.load(Ordering::Relaxed) as f64
                    / 1000.0,
                frontend_write_us: self.stage_frontend_write_ns.load(Ordering::Relaxed) as f64
                    / 1000.0,
            },
            db_time_ms: ns_to_ms(self.db_wait_ns.load(Ordering::Relaxed)),
            operations: OperationsSnapshot {
                passthrough_enabled: self.control.passthrough(),
                passthrough_toggles_total: self.control.passthrough_toggles_total(),
                draining: self.control.draining(),
                inflight_turns: self.control.inflight_turns(),
                drain_rejected_total: self.control.drain_rejected_total(),
                quarantined_templates_total: self.control.quarantined_templates_total(),
                quarantined_templates: self
                    .control
                    .quarantined_templates()
                    .into_iter()
                    .map(|h| format!("{h:016x}"))
                    .collect(),
            },
            eliminated_across_connections,
            chains,
        }
    }

    pub fn format_roi_receipt(&self, elapsed_secs: f64) -> String {
        let snap = self.snapshot();
        let secs = elapsed_secs.max(0.001);
        let observed_qps = (snap.frontend_queries_total as f64) / secs;
        let projected_qps = (snap.audit_would_be_backend_queries as f64) / secs;
        let saved_queries = snap
            .frontend_queries_total
            .saturating_sub(snap.audit_would_be_backend_queries);
        let saved_rtt_ms_at_2ms = (saved_queries as f64) * 2.0;

        let (tier_from, tier_to, monthly_savings_usd) = if snap.query_reduction_pct >= 80.0 {
            ("db.r6g.2xlarge (Multi-AZ)", "db.r6g.large (Multi-AZ)", 1432)
        } else if snap.query_reduction_pct >= 50.0 {
            ("db.r6g.xlarge (Multi-AZ)", "db.r6g.large (Multi-AZ)", 477)
        } else {
            ("db.r6g.large (Multi-AZ)", "db.r6g.large (headroom)", 0)
        };

        let mut out = String::new();
        out.push_str(
            "================================================================================\n",
        );
        out.push_str(&format!(
            " Rowtrap {} TELEMETRY & ROI RECEIPT (window: {:.2}s)\n",
            match snap.mode {
                ProxyMode::Proxy => "ACTIVE PROXY",
                ProxyMode::Audit => "PASSIVE AUDIT (--audit)",
            },
            secs
        ));
        out.push_str(
            "================================================================================\n",
        );
        out.push_str(&format!(
            " Intercepted Frontend Queries : {}\n",
            snap.frontend_queries_total
        ));
        out.push_str(&format!(
            " Actual Upstream PG Queries   : {}\n",
            snap.backend_queries_total
        ));
        out.push_str(&format!(
            " Projected Rowtrap PG Queries  : {} ({} queries eliminated)\n",
            snap.audit_would_be_backend_queries, saved_queries
        ));
        if snap.eliminated_across_connections > 0 {
            out.push_str(&format!(
                " Only by Fixing the Code      : {} of those ({ACROSS_CONNECTIONS_NOTE})\n",
                snap.eliminated_across_connections
            ));
        }
        out.push_str(&format!(
            " N+1 Waterfall Chains Detected: {}\n",
            snap.audit_chains_detected
        ));
        out.push_str(&format!(
            " Query Collapse Ratio         : {:.2}x ({:.1}% backend QPS reduction)\n",
            snap.collapse_ratio, snap.query_reduction_pct
        ));
        out.push_str(&format!(
            " Observed -> Projected QPS    : {:.1} QPS -> {:.1} QPS\n",
            observed_qps, projected_qps
        ));
        out.push_str(&format!(
            " Cumulative Cloud RTT Saved   : {:.1} ms (@ 2.0ms Multi-AZ RDS RTT)\n",
            saved_rtt_ms_at_2ms
        ));
        out.push_str(&format!(
            " MVCC Non-Empty Buffer Flushes: {} (barriers: {}, burst-gap: {}) | Fail-Closed: {}\n",
            snap.mvcc_write_flushes,
            snap.barrier_events_total,
            snap.burst_gap_flushes_total,
            snap.fail_closed_total
        ));
        out.push_str(&format!(
            " Estimated RDS Downsize ROI   : {} -> {}\n",
            tier_from, tier_to
        ));
        out.push_str(&format!(
            " Estimated Cloud Savings      : ~${}/month (~${}/year)\n",
            monthly_savings_usd,
            monthly_savings_usd * 12
        ));

        if !snap.chains.is_empty() {
            out.push_str(
                "--------------------------------------------------------------------------------\n",
            );
            out.push_str(" Top Detected N+1 Waterfall Lineages:\n");
            for (idx, c) in snap.chains.iter().take(5).enumerate() {
                // Audit mode: what is left after the projected savings, also for a loop over a pool.
                let batches = match snap.mode {
                    ProxyMode::Proxy => c.collapsed_batches + 1,
                    ProxyMode::Audit => c.projected_child_queries(),
                };
                out.push_str(&format!(
                    "  [{}] Parent ({}) : {}\n      Child  ({}) : {}\n      Impact : {} child queries -> {} LATERAL batches ({} eliminated)\n",
                    idx + 1,
                    c.parent_column,
                    truncate_sql(&c.parent_sql, RECEIPT_SQL_MAX_CHARS),
                    c.child_column,
                    truncate_sql(&c.child_template_sql, RECEIPT_SQL_MAX_CHARS),
                    c.observed_child_queries,
                    batches,
                    c.queries_eliminated
                ));
            }
        }
        if snap.mode == ProxyMode::Audit && !snap.chains.is_empty() {
            out.push_str(
                "--------------------------------------------------------------------------------\n",
            );
            out.push_str(&snap.waste_summary());
        }
        out.push_str(
            "================================================================================\n",
        );
        out
    }
}

/// Identity of a parent query: its SQL plus the column supplying keys.
pub(crate) fn chain_parent_key(parent_sql: &str, parent_column: &str) -> u64 {
    fast_hash64(&format!("{parent_sql}\n{parent_column}"))
}

/// Identity of a chain's parent side in the reports: like [`chain_parent_key`], but only the start
/// of the SQL counts.
fn chain_record_key(parent_sql: &str, parent_column: &str) -> u64 {
    fast_hash64(&format!(
        "{}\n{parent_column}",
        truncate_sql(parent_sql, RECEIPT_SQL_MAX_CHARS)
    ))
}

fn truncate_sql(sql: &str, max_chars: usize) -> String {
    let collapsed: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= max_chars {
        collapsed
    } else {
        let mut cut = max_chars;
        while !collapsed.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...", &collapsed[..cut])
    }
}
