use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rowtrap_ast::fast_hash64;
use rowtrap_wire::{
    CompactKey, KeyFamily, RowDescription, SelectedColSpec, scan_datarow_selected_columns,
};

use crate::buffer::{BufferKey, MicroBuffer};
use crate::pool::OwnMatch;
use crate::writes::{Overwrite, WriteView};

pub const MAX_LINEAGE_SOURCES: usize = 64;
pub const MAX_LINEAGE_ROWS_PER_SOURCE: usize = 4096;
pub const SLOW_START_WINDOWS: [usize; 4] = [8, 32, 128, 512];
/// An N+1 needs this many different parent keys. Reading one or two rows again and again is a
/// repeated query, which `WHERE id = ANY(...)` would not save.
pub(crate) const MIN_DISTINCT_KEYS: usize = 3;
/// Audit mode: a loop is over after a pause this long, even if `--burst-gap-ms` is shorter.
const LOOP_PAUSE: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct LineageColumn {
    pub col_index: usize,
    pub col_name: Arc<str>,
    pub family: KeyFamily,
    /// Ordered sequence of non-NULL compact keys observed in this column.
    pub keys: Vec<CompactKey>,
    /// Fast map from compact key -> first index in `keys`.
    pub first_pos: HashMap<CompactKey, usize>,
}

#[derive(Debug, Clone)]
pub struct LineageSource {
    pub source_id: u64,
    pub origin_sql: Arc<str>,
    pub table_name: Arc<str>,
    pub columns: Vec<LineageColumn>,
    selected_specs: Vec<SelectedColSpec>,
    read_at: Instant,
    pub row_count: usize,
    pub is_child_waterfall_stream: bool,
    /// Rows of the largest of the results in here.
    largest_result: usize,
    /// Audit mode: the keys that a child query's results were read for, [`MIN_DISTINCT_KEYS`] at most.
    read_for: HashSet<CompactKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EdgeKey {
    child_template_hash: u64,
    child_slot_id: usize,
    non_target_params_hash: u64,
    parent_source_id: u64,
    parent_col_pos: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StructuralLineageKey {
    parent_table_hash: u64,
    parent_col_hash: u64,
    child_template_hash: u64,
    child_slot_id: usize,
}

#[derive(Debug, Clone, Copy)]
struct SsthreshProfile {
    /// Current TCP Reno slow-start threshold in keys (`8..=512`).
    ssthresh: usize,
    /// Consecutive high-utilization (`>= 50%`) batch windows observed.
    full_util_streak: u32,
}

#[derive(Debug, Clone)]
struct EdgeState {
    seen_count: usize,
    next_window: usize,
    structural_key: StructuralLineageKey,
    total_consumed_in_loop: usize,
    active_batch_prefetched: usize,
    active_batch_consumed: usize,
    active_batch_closed: bool,
    batch_opened_at: Instant,
}

impl EdgeState {
    fn new(structural_key: StructuralLineageKey, next_window: usize) -> Self {
        Self {
            seen_count: 0,
            next_window,
            structural_key,
            total_consumed_in_loop: 0,
            active_batch_prefetched: 0,
            active_batch_consumed: 0,
            active_batch_closed: true,
            batch_opened_at: Instant::now(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BatchPlan {
    pub parent_source_id: u64,
    pub parent_sql: Arc<str>,
    pub parent_table: Arc<str>,
    pub parent_col_name: Arc<str>,
    pub slot_id: usize,
    pub family: KeyFamily,
    /// Compact keys to dispatch in `unnest($1::<type>[])`, guaranteed `batch_keys[0] == current_key`.
    pub batch_keys: Vec<CompactKey>,
}

/// Names one parent query column in the reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentLabel {
    pub sql: Arc<str>,
    pub table: Arc<str>,
    pub column: Arc<str>,
}

/// What one loop has added to a chain's record. A key only counts once in each loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Contribution {
    pub observed: u64,
    pub batches: u64,
    pub prefetched: u64,
    pub eliminated: u64,
    pub prefetch_hits: u64,
    /// Lookups that came before the first batch of their loop. They are not part of `observed`.
    pub first_lookups: u64,
    /// Time all of these lookups waited for PostgreSQL.
    pub db_ns: u64,
}

impl std::ops::AddAssign for Contribution {
    fn add_assign(&mut self, other: Self) {
        self.observed += other.observed;
        self.batches += other.batches;
        self.prefetched += other.prefetched;
        self.eliminated += other.eliminated;
        self.prefetch_hits += other.prefetch_hits;
        self.first_lookups += other.first_lookups;
        self.db_ns += other.db_ns;
    }
}

impl std::ops::Sub for Contribution {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self {
            observed: self.observed.saturating_sub(other.observed),
            batches: self.batches.saturating_sub(other.batches),
            prefetched: self.prefetched.saturating_sub(other.prefetched),
            eliminated: self.eliminated.saturating_sub(other.eliminated),
            prefetch_hits: self.prefetch_hits.saturating_sub(other.prefetch_hits),
            first_lookups: self.first_lookups.saturating_sub(other.first_lookups),
            db_ns: self.db_ns.saturating_sub(other.db_ns),
        }
    }
}

/// A burst turned out to belong to another parent than the one it was first credited to.
#[derive(Debug, Clone)]
pub struct Reattribution {
    pub template_hash: u64,
    pub from: ParentLabel,
    pub to: ParentLabel,
    pub amounts: Contribution,
}

/// A parent column that could explain a burst.
#[derive(Debug)]
struct BurstCandidate {
    source_id: u64,
    col_pos: usize,
    /// How many of the burst's distinct keys this column holds.
    covered: usize,
    /// The FK column and the table end in the same word (`group_id`, `ipam_fhrpgroup`).
    hint: bool,
}

/// Audit mode: consecutive lookups of one child query, and every parent that could explain them.
/// Which parent it was only shows once several keys are known.
#[derive(Debug)]
struct AuditBurst {
    tier: u8,
    keys: HashSet<CompactKey>,
    newest_source_id: u64,
    candidates: Vec<BurstCandidate>,
    label: ParentLabel,
    relabelled: bool,
    amounts: Contribution,
}

/// One child query of a loop: its template, slot and other parameters.
type LoopKey = (u64, usize, u64);

/// Audit mode: consecutive lookups of one child query with the keys of one parent column.
#[derive(Debug)]
struct AuditLoop {
    source_id: u64,
    col_pos: usize,
    tier: u8,
    label: ParentLabel,
    /// Every key that was looked up.
    keys: HashSet<CompactKey>,
    last_at: Instant,
    /// Keys that the simulated batches have fetched and nobody has asked for yet.
    fetched: HashSet<CompactKey>,
    fetched_at: Instant,
    /// Places left in the last batch for rows that the parent has not returned yet.
    room: usize,
    batches: usize,
    /// What the lookups add to the chain, until there are enough different keys to call it one.
    pending: Contribution,
    reported: bool,
}

/// Audit mode: one lookup of a child query.
pub(crate) struct AuditLookup<'a> {
    pub template_hash: u64,
    pub slot_id: usize,
    pub non_target_params_hash: u64,
    pub child_table: &'a str,
    pub child_column: &'a str,
    /// The key it asks for, in every type it could have.
    pub keys: &'a [CompactKey],
}

/// The loop that a lookup belongs to.
#[derive(Debug)]
pub(crate) struct AuditMatch {
    loop_key: LoopKey,
    parent: (u64, usize),
    amounts: Contribution,
    pub own: OwnMatch,
    /// This lookup makes the loop a chain.
    pub is_first_report: bool,
    pub read_for: Option<ReadFor>,
}

/// Why a child query ran: for a key of an earlier result.
#[derive(Debug, Clone)]
pub(crate) struct ReadFor {
    template_hash: u64,
    source_id: u64,
    key: CompactKey,
}

/// Bursts tracked per connection. They are dropped at every burst gap and write anyway. At the limit
/// all of them are dropped at once: chains already reported stay, and later keys start a new burst.
const MAX_AUDIT_BURSTS: usize = 512;
/// A better-fitting parent only beats a more recent one if at most this many results lie between
/// them: a small table read long ago fits by coincidence.
const FIT_NEIGHBOURS: u64 = 8;

/// Whether `older` explains a burst of `covered` keys better than the more recent `newer` does:
/// all of its keys were looked up, but fewer than half of the other's.
pub(crate) fn fits_better(covered: usize, older_keys: usize, newer_keys: usize) -> bool {
    covered >= older_keys && covered * 2 < newer_keys
}

pub struct MissedSlotQuery<'a> {
    pub template_hash: u64,
    pub slot_id: usize,
    pub child_table: &'a str,
    pub slot_col_name: &'a str,
    pub non_target_params_hash: u64,
    pub result_format_tag: u64,
    pub candidate_keys: &'a [CompactKey],
    pub has_template_meta: bool,
}

pub struct WaterfallDetector {
    next_source_id: u64,
    sources: VecDeque<LineageSource>,
    edges: HashMap<EdgeKey, EdgeState>,
    active_edge_by_template: HashMap<(u64, usize), EdgeKey>,
    /// TCP Reno `ssthresh` confidence & multiplicative-decrease memory per `(parent_table.col -> child_template.slot)`:
    /// promotes on high utilization (`>= 50%` consumed) and halves (`ssthresh = (ssthresh / 2).max(8)`) whenever
    /// a closed batch window (`>= 16` keys) consumes `< 50%` of its prefetched keys.
    proven_ssthresh: HashMap<StructuralLineageKey, SsthreshProfile>,
    pending_demotions: u64,
    child_source_links: HashMap<(u64, u64), u64>,
    blacklisted_templates: HashSet<u64>,
    /// Audit mode only: the child query's current burst, and its loops, one for each parent column.
    audit_bursts: HashMap<LoopKey, AuditBurst>,
    audit_loops: HashMap<LoopKey, Vec<AuditLoop>>,
    reattributions: Vec<Reattribution>,
    /// Audit mode: the loop and parent column that the query running now belongs to.
    running: Option<(LoopKey, (u64, usize))>,
    /// Audit mode: what the run has written, on all connections.
    writes: WriteView,
    schema_seen: Option<Instant>,
    /// Audit mode: something was written since the last new list of rows.
    written: bool,
}

impl Default for WaterfallDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl WaterfallDetector {
    pub fn new() -> Self {
        Self::watching(WriteView::default())
    }

    pub(crate) fn watching(writes: WriteView) -> Self {
        Self {
            next_source_id: 1,
            sources: VecDeque::with_capacity(MAX_LINEAGE_SOURCES),
            edges: HashMap::new(),
            active_edge_by_template: HashMap::new(),
            proven_ssthresh: HashMap::new(),
            pending_demotions: 0,
            child_source_links: HashMap::new(),
            blacklisted_templates: HashSet::new(),
            audit_bursts: HashMap::new(),
            audit_loops: HashMap::new(),
            reattributions: Vec::new(),
            running: None,
            writes,
            schema_seen: None,
            written: false,
        }
    }

    /// Audit mode: finds the loop a lookup belongs to, or `None` if no earlier result explains it.
    /// Every match has to be passed to [`report_lookup`](Self::report_lookup).
    ///
    /// Counts what batching would save: the first lookup is needed, and then one query for each
    /// batch of 8, 32, 128 and 512 keys. `fetched_for` says how long a fetched key stays valid.
    pub(crate) fn count_lookup(&mut self, q: &AuditLookup<'_>, fetched_for: Duration) -> Option<AuditMatch> {
        let now = Instant::now();
        let loop_key = (q.template_hash, q.slot_id, q.non_target_params_hash);
        let overwrites = self.overwrites(q.child_table, q.child_column, q.keys);
        let found = self.find_parent(q.child_table, q.child_column, q.keys, Some(&overwrites));
        if let Some((src_idx, _, key, _)) = &found {
            // `SELECT id ... WHERE id = 7` returns the 7 it was asked for. That is no new list of rows,
            // so asking for it again goes on with the same loop.
            let source_id = self.sources[*src_idx].source_id;
            let is_echo = self.child_source_links.iter().any(|((template, _), id)| *template == q.template_hash && *id == source_id);
            let loops = self.audit_loops.get_mut(&loop_key).into_iter().flatten();
            if let Some(l) = loops.into_iter().find(|l| is_echo && l.keys.contains(key)) {
                l.last_at = now;
                return Some(AuditMatch {
                    loop_key,
                    parent: (l.source_id, l.col_pos),
                    amounts: Contribution::default(),
                    own: OwnMatch::Repeat,
                    is_first_report: false,
                    read_for: Some(ReadFor { template_hash: q.template_hash, source_id, key: key.clone() }),
                });
            }
        }
        let burst_label = found.as_ref().and_then(|(src_idx, col_pos, key, tier)| {
            self.attribute_burst(loop_key, (q.child_table, q.child_column), key, (*src_idx, *col_pos, *tier), &overwrites)
        });

        let sources = &self.sources;
        let is_hidden = |l: &AuditLoop, key: &CompactKey| {
            source_by_id(sources, l.source_id).is_some_and(|s| s.is_hidden(l.col_pos, key, l.tier, &overwrites))
        };
        // A key that a batch has fetched belongs to that loop, whatever else holds it by now.
        let fetched = self.audit_loops.get(&loop_key).and_then(|loops| {
            loops
                .iter()
                .filter(|l| now.saturating_duration_since(l.fetched_at) <= fetched_for)
                .filter_map(|l| {
                    let key = q.keys.iter().find(|k| l.fetched.contains(*k) && !is_hidden(l, k))?;
                    Some((l.fetched_at, (l.source_id, l.col_pos), key.clone()))
                })
                .max_by_key(|(at, ..)| *at)
        });
        let source_id = found.as_ref().map(|(src_idx, ..)| self.sources[*src_idx].source_id);
        let (parent, key) = match (fetched, &found) {
            (Some((_, parent, key)), _) => (parent, key),
            (None, Some((_, col_pos, key, _))) => ((source_id?, *col_pos), key.clone()),
            (None, None) => return None,
        };

        if !self.audit_loops.contains_key(&loop_key) && self.audit_loops.len() >= MAX_AUDIT_BURSTS {
            let last_at = |loops: &[AuditLoop]| loops.iter().map(|l| l.last_at).max();
            if let Some(oldest) = self.audit_loops.iter().min_by_key(|(_, loops)| last_at(loops)).map(|(k, _)| *k) {
                self.audit_loops.remove(&oldest);
            }
        }
        let loops = self.audit_loops.entry(loop_key).or_default();
        let at = match loops.iter().position(|l| (l.source_id, l.col_pos) == parent) {
            Some(at) => at,
            None => {
                let (src_idx, col_pos, _, tier) = found.as_ref()?;
                if loops.len() >= MAX_LINEAGE_SOURCES {
                    loops.remove(0);
                }
                let mut next = AuditLoop::new(parent, *tier, self.sources[*src_idx].label(*col_pos), now);
                // The burst has been reported below another result, and goes on with this one.
                next.reported = burst_label.is_some() && self.audit_bursts.get(&loop_key).is_some_and(|b| b.amounts.observed > 0);
                loops.push(next);
                loops.len() - 1
            }
        };
        let current = &mut loops[at];
        current.last_at = now;
        if let Some(label) = burst_label.filter(|_| current.tier <= AFFINITY_ROLE) {
            current.label = label;
        }
        let was_fetched = current.fetched.remove(&key);
        let mut amounts = Contribution::default();
        let mut own = OwnMatch::Repeat;
        if current.keys.insert(key.clone()) {
            let stream = source_by_id(&self.sources, parent.0).filter(|s| s.is_child_waterfall_stream);
            if was_fetched || (stream.is_some() && current.room > 0) {
                current.room -= usize::from(!was_fetched);
                amounts = Contribution { observed: 1, eliminated: 1, prefetch_hits: 1, ..amounts };
                own = OwnMatch::Hit;
            } else if current.keys.len() == 1 {
                amounts.first_lookups = 1;
                own = OwnMatch::Seed;
            } else {
                let window = SLOW_START_WINDOWS[current.batches.min(SLOW_START_WINDOWS.len() - 1)];
                let fetched = current.fetch(source_by_id(&self.sources, parent.0), &key, window, now);
                current.room = if stream.is_some() { window - fetched } else { 0 };
                let prefetched = fetched as u64;
                amounts = Contribution { observed: 1, batches: 1, prefetched, ..amounts };
                own = OwnMatch::Batch;
            }
        }
        if !current.reported {
            current.pending += amounts;
        }
        let is_first_report = !current.reported
            && own != OwnMatch::Repeat
            && current.keys.len() >= MIN_DISTINCT_KEYS
            && source_by_id(&self.sources, parent.0).is_none_or(LineageSource::is_list);
        if !current.reported && !is_first_report && own != OwnMatch::Repeat {
            own = OwnMatch::Seed;
        }
        let read_for = source_id.map(|source_id| ReadFor { template_hash: q.template_hash, source_id, key });
        Some(AuditMatch { loop_key, parent, amounts, own, is_first_report, read_for })
    }

    /// Audit mode: what a lookup adds to a chain, and to which. Nothing until the loop has asked for
    /// [`MIN_DISTINCT_KEYS`] different keys, and then all of it.
    ///
    /// `earlier_are_counted`: the pool has already reported the lookups before this one.
    pub(crate) fn report_lookup(&mut self, m: &AuditMatch, earlier_are_counted: bool) -> Option<(ParentLabel, Contribution)> {
        let current = self.audit_loops.get_mut(&m.loop_key)?.iter_mut().find(|l| (l.source_id, l.col_pos) == m.parent)?;
        if m.own == OwnMatch::Repeat {
            return None;
        }
        self.running = Some((m.loop_key, m.parent));
        if !current.reported && !m.is_first_report {
            return None;
        }
        let earlier = std::mem::take(&mut current.pending);
        let amounts = if m.is_first_report && !earlier_are_counted { earlier } else { m.amounts };
        current.reported = true;
        if let Some(burst) = self.audit_bursts.get_mut(&m.loop_key).filter(|_| current.tier <= AFFINITY_ROLE) {
            burst.amounts += amounts;
        }
        Some((current.label.clone(), amounts))
    }

    /// Audit mode: the lookup reported last has finished after `ns`.
    pub(crate) fn finish_lookup(&mut self, ns: u64) {
        let Some((loop_key, parent)) = self.running.take() else {
            return;
        };
        let loops = self.audit_loops.get_mut(&loop_key).into_iter().flatten();
        let Some(current) = loops.into_iter().find(|l| (l.source_id, l.col_pos) == parent) else {
            return;
        };
        if !current.reported {
            current.pending.db_ns += ns;
        } else if let Some(burst) = self.audit_bursts.get_mut(&loop_key).filter(|_| current.tier <= AFFINITY_ROLE) {
            burst.amounts.db_ns += ns;
        }
    }

    /// Audit mode: results of the simulated batches are stale. Their loops go on.
    pub(crate) fn end_batches(&mut self) {
        for l in self.audit_loops.values_mut().flatten() {
            l.fetched.clear();
            l.room = 0;
        }
    }

    /// Audit mode: nothing after this belongs to a loop from before. Returns whether there was one.
    pub(crate) fn end_loops(&mut self) -> bool {
        self.written = false;
        self.audit_bursts.clear();
        let had_loops = !self.audit_loops.is_empty();
        self.audit_loops.clear();
        had_loops
    }

    /// Audit mode: the connection was silent for longer than the burst gap.
    pub(crate) fn note_pause(&mut self) {
        self.audit_bursts.clear();
        self.end_batches();
        let now = Instant::now();
        self.audit_loops.retain(|_, loops| {
            loops.retain(|l| now.saturating_duration_since(l.last_at) <= LOOP_PAUSE);
            !loops.is_empty()
        });
    }

    /// Audit mode: a loop may write on every pass, so it goes on after this. But a new list of rows
    /// that is read after a write has nothing to do with keys from before it.
    pub(crate) fn note_write(&mut self) {
        self.written = !self.audit_loops.is_empty();
    }

    /// Audit mode: remembers the keys that a query returned, and why it ran.
    pub(crate) fn learn_rows(&mut self, sql: &Arc<str>, table: &str, row_desc: &RowDescription, rows: &[Bytes], read_for: Option<ReadFor>) {
        if self.written && read_for.is_none() && rows.len() > 1 {
            self.end_loops();
        }
        let link = read_for.as_ref().map(|r| (r.template_hash, r.source_id));
        let source_id = self.record_result_rows(sql, table, row_desc, rows, link);
        let source = self.sources.iter_mut().rev().find(|s| Some(s.source_id) == source_id);
        if let (Some(source), Some(read_for)) = (source.filter(|s| s.read_for.len() < MIN_DISTINCT_KEYS), read_for) {
            source.read_for.insert(read_for.key);
        }
    }

    /// Audit mode: forgets what was read before the schema was last changed, on any connection.
    /// Whatever a migration read does not explain the queries after it.
    pub(crate) fn forget_older_schema(&mut self) {
        let changed_at = self.writes.log.last_schema_change(&self.writes.database);
        if changed_at == self.schema_seen {
            return;
        }
        self.schema_seen = changed_at;
        self.sources.retain(|s| changed_at.is_none_or(|at| s.read_at > at));
        let sources = &self.sources;
        self.child_source_links.retain(|&(_, parent), child| {
            source_by_id(sources, parent).is_some() && source_by_id(sources, *child).is_some()
        });
        self.audit_bursts.clear();
        self.audit_loops.retain(|_, loops| {
            loops.retain(|l| source_by_id(sources, l.source_id).is_some());
            !loops.is_empty()
        });
    }

    pub(crate) fn writes(&self) -> &WriteView {
        &self.writes
    }

    /// The writes that could be where a lookup got its key from, for each of `keys`.
    fn overwrites(&mut self, child_table: &str, child_column: &str, keys: &[CompactKey]) -> Vec<(CompactKey, Overwrite)> {
        keys.iter()
            .flat_map(|key| {
                let found = self.writes.of_key(key, child_table, child_column);
                found.into_iter().map(|o| (key.clone(), o))
            })
            .collect()
    }

    /// Findings to move to another parent since the last call.
    pub fn take_reattributions(&mut self) -> Vec<Reattribution> {
        std::mem::take(&mut self.reattributions)
    }

    /// How strongly this connection's own results explain a child lookup, or `None` if they don't.
    pub(crate) fn own_parent_tier(
        &mut self,
        child_table: &str,
        slot_col_name: &str,
        candidate_keys: &[CompactKey],
    ) -> Option<u8> {
        let overwrites = self.overwrites(child_table, slot_col_name, candidate_keys);
        self.find_parent(child_table, slot_col_name, candidate_keys, Some(&overwrites))
            .map(|(.., tier)| tier)
    }

    /// Audit mode: names the parent that explains the current burst best, given the parent that
    /// [`find_parent`](Self::find_parent) chose for this key alone.
    ///
    /// Only role-named keys (`owner_id`, `assigned_object_id`) are weighed again: they fit any
    /// table's `id`. A key that spells out its table has already been matched by name.
    fn attribute_burst(
        &mut self,
        burst_key: LoopKey,
        (child_table, slot_col_name): (&str, &str),
        key: &CompactKey,
        (src_idx, col_pos, tier): (usize, usize, u8),
        overwrites: &[(CompactKey, Overwrite)],
    ) -> Option<ParentLabel> {
        if tier > AFFINITY_ROLE {
            return None;
        }
        let chosen = self.label(src_idx, col_pos);
        let sources = &self.sources;
        // Every column of the same tier that holds `key`, in results after `after`.
        let holding = |after: u64| {
            sources
                .iter()
                .rev()
                .take_while(move |s| s.source_id > after)
                .flat_map(|s| s.columns.iter().enumerate().map(move |(pos, col)| (s, pos, col)))
                .filter(|(s, pos, col)| {
                    col.first_pos.contains_key(key)
                        && !s.is_hidden(*pos, key, tier, overwrites)
                        && fk_affinity_tier(&s.table_name, &col.col_name, child_table, slot_col_name)
                            == tier
                })
                .map(|(s, col_pos, _)| (s.source_id, col_pos, name_hint(slot_col_name, &s.table_name)))
        };
        let column = |c: &BurstCandidate| source_by_id(sources, c.source_id).map(|s| &s.columns[c.col_pos]);
        let newest_source_id = sources.back().map_or(0, |s| s.source_id);

        // Continue the burst if one parent can still explain all of it.
        let continued = self.audit_bursts.get_mut(&burst_key).is_some_and(|burst| {
            let joining: Vec<_> = holding(burst.newest_source_id).collect();
            let repeated = burst.keys.contains(key);
            if burst.tier != tier || (repeated && !joining.is_empty()) {
                return false;
            }
            burst.newest_source_id = newest_source_id;
            burst.candidates.retain(|c| column(c).is_some());
            if !repeated && burst.keys.len() < MAX_LINEAGE_ROWS_PER_SOURCE {
                burst.keys.insert(key.clone());
                for c in &mut burst.candidates {
                    let holds = source_by_id(sources, c.source_id)
                        .is_some_and(|s| s.columns[c.col_pos].first_pos.contains_key(key) && !s.is_hidden(c.col_pos, key, tier, overwrites));
                    c.covered += usize::from(holds);
                }
            }
            for (source_id, col_pos, hint) in joining {
                let mut c = BurstCandidate { source_id, col_pos, covered: 0, hint };
                c.covered = column(&c).map_or(0, |col| {
                    burst.keys.iter().filter(|k| col.first_pos.contains_key(*k)).count()
                });
                burst.candidates.push(c);
            }
            burst.candidates.iter().any(|c| c.covered >= burst.keys.len())
        });
        if !continued {
            let candidates = holding(0)
                .map(|(source_id, col_pos, hint)| BurstCandidate { source_id, col_pos, covered: 1, hint })
                .collect();
            if self.audit_bursts.len() >= MAX_AUDIT_BURSTS {
                self.audit_bursts.clear();
            }
            self.audit_bursts.insert(
                burst_key,
                AuditBurst {
                    tier,
                    keys: HashSet::from([key.clone()]),
                    newest_source_id,
                    candidates,
                    label: chosen.clone(),
                    relabelled: false,
                    amounts: Contribution::default(),
                },
            );
        }

        let burst = self.audit_bursts.get_mut(&burst_key)?;
        // Most recent first, then by column: the order in which candidates win a draw.
        burst
            .candidates
            .sort_by(|a, b| b.source_id.cmp(&a.source_id).then(a.col_pos.cmp(&b.col_pos)));
        let distinct = |c: &BurstCandidate| column(c).map_or(0, |col| col.first_pos.len());
        let best = burst.candidates.iter().reduce(|best, c| {
            let wins = match c.covered.cmp(&best.covered) {
                Ordering::Greater => true,
                Ordering::Less => false,
                Ordering::Equal if c.source_id == best.source_id => false,
                Ordering::Equal if c.hint != best.hint => c.hint,
                Ordering::Equal => {
                    best.source_id - c.source_id <= FIT_NEIGHBOURS
                        && fits_better(c.covered, distinct(c), distinct(best))
                }
            };
            if wins { c } else { best }
        });
        let label = best
            .and_then(|c| {
                let source = source_by_id(sources, c.source_id)?;
                Some(source.label(c.col_pos))
            })
            .unwrap_or(chosen);
        if label != burst.label {
            let from = std::mem::replace(&mut burst.label, label.clone());
            burst.relabelled = true;
            if burst.amounts != Contribution::default() {
                self.reattributions.push(Reattribution {
                    template_hash: burst_key.0,
                    from,
                    to: label.clone(),
                    amounts: burst.amounts,
                });
            }
        }
        Some(label)
    }

    fn label(&self, src_idx: usize, col_pos: usize) -> ParentLabel {
        self.sources[src_idx].label(col_pos)
    }

    #[inline]
    pub fn take_demotions(&mut self) -> u64 {
        std::mem::take(&mut self.pending_demotions)
    }

    /// Closes all active open batch windows (e.g., on burst-gap flush or MVCC barrier),
    /// applying TCP Reno multiplicative decrease (`ssthresh = (ssthresh / 2).max(8)`) to any under-utilized window.
    pub fn close_all_open_windows(&mut self) {
        let mut demotions = 0u64;
        for state in self.edges.values_mut() {
            if finalize_edge_window(state, &mut self.proven_ssthresh) {
                demotions += 1;
            }
        }
        self.pending_demotions += demotions;
    }

    /// Closes only open batch windows whose own lifetime has exceeded `ttl` (preventing an old
    /// expiring FIFO entry from prematurely closing a freshly opened batch window).
    pub fn close_expired_windows(&mut self, ttl: Duration) {
        let now = Instant::now();
        let mut demotions = 0u64;
        for state in self.edges.values_mut() {
            if !state.active_batch_closed
                && now.duration_since(state.batch_opened_at) > ttl
                && finalize_edge_window(state, &mut self.proven_ssthresh)
            {
                demotions += 1;
            }
        }
        self.pending_demotions += demotions;
    }

    /// Immediately flushes the entire per-connection Lineage Ring (used on multi-tenant RLS `set_config`,
    /// `SET`/`RESET`, `DISCARD`, `DEALLOCATE ALL`, and `COPY` barriers so zero keys cross tenant boundaries).
    /// Returns the number of active lineage sources cleared.
    pub fn clear_all_lineage(&mut self) -> usize {
        self.close_all_open_windows();
        self.end_loops();
        let count = self.sources.len();
        self.sources.clear();
        self.edges.clear();
        self.active_edge_by_template.clear();
        self.child_source_links.clear();
        count
    }

    pub fn blacklist_template(&mut self, template_hash: u64) {
        self.blacklisted_templates.insert(template_hash);
    }

    #[inline]
    pub fn is_blacklisted(&self, template_hash: u64) -> bool {
        self.blacklisted_templates.contains(&template_hash)
    }

    /// Zero-waste `DataRow` lineage ingestion: evaluates `RowDescription` OIDs ONCE per statement
    /// and extracts ONLY key-eligible columns (`int2`, `int4`, `int8`, `uuid`, and `text`/`varchar` `<= 64` bytes).
    pub fn record_result_rows(
        &mut self,
        origin_sql: &Arc<str>,
        primary_table: &str,
        row_desc: &RowDescription,
        data_rows: &[Bytes],
        linked_to_parent: Option<(u64, u64)>,
    ) -> Option<u64> {
        if data_rows.is_empty() || row_desc.fields.is_empty() {
            return None;
        }

        if let Some(link_key) = linked_to_parent {
            if let Some(&existing_source_id) = self.child_source_links.get(&link_key) {
                if let Some(source) = self
                    .sources
                    .iter_mut()
                    .find(|s| s.source_id == existing_source_id)
                {
                    append_rows_to_source(source, data_rows);
                    return Some(existing_source_id);
                }
            }
        }

        // Before starting a fresh parent source for `primary_table`, close any active batch windows
        // derived from a prior `primary_table` parent and apply TCP Reno multiplicative decrease if `< 50%` consumed.
        if !primary_table.is_empty() {
            let pt_hash = fast_hash64(primary_table);
            let mut demotions = 0u64;
            for state in self.edges.values_mut() {
                if state.structural_key.parent_table_hash == pt_hash
                    && finalize_edge_window(state, &mut self.proven_ssthresh)
                {
                    demotions += 1;
                }
            }
            self.pending_demotions += demotions;
        }

        let cap = data_rows.len().min(MAX_LINEAGE_ROWS_PER_SOURCE);
        let mut columns = Vec::new();
        let mut selected_specs = Vec::new();
        for (col_index, field) in row_desc.fields.iter().enumerate() {
            if let Some(family) = KeyFamily::from_oid(field.type_oid) {
                let lineage_col_pos = columns.len();
                columns.push(LineageColumn {
                    col_index,
                    col_name: Arc::from(field.name.as_str()),
                    family,
                    keys: Vec::with_capacity(cap),
                    first_pos: HashMap::with_capacity(cap),
                });
                selected_specs.push(SelectedColSpec {
                    col_index,
                    lineage_col_pos,
                    type_oid: field.type_oid,
                    format_code: field.format_code,
                });
            }
        }
        if columns.is_empty() {
            return None;
        }

        let resolved_table: Arc<str> = if !primary_table.is_empty() {
            Arc::from(primary_table)
        } else {
            Arc::from(extract_primary_table_name(origin_sql))
        };

        let source_id = self.next_source_id;
        self.next_source_id += 1;
        let mut source = LineageSource {
            source_id,
            origin_sql: origin_sql.clone(),
            table_name: resolved_table,
            columns,
            selected_specs,
            read_at: Instant::now(),
            row_count: 0,
            is_child_waterfall_stream: linked_to_parent.is_some(),
            largest_result: 0,
            read_for: HashSet::new(),
        };
        append_rows_to_source(&mut source, data_rows);

        if source.columns.iter().all(|c| c.keys.is_empty()) {
            return None;
        }

        if self.sources.len() >= MAX_LINEAGE_SOURCES {
            if let Some(evicted) = self.sources.pop_front() {
                let mut demotions = 0u64;
                for (ek, state) in &mut self.edges {
                    if ek.parent_source_id == evicted.source_id
                        && finalize_edge_window(state, &mut self.proven_ssthresh)
                    {
                        demotions += 1;
                    }
                }
                self.pending_demotions += demotions;
                self.edges
                    .retain(|k, _| k.parent_source_id != evicted.source_id);
                self.active_edge_by_template
                    .retain(|_, ek| ek.parent_source_id != evicted.source_id);
                self.child_source_links.retain(|&(_, p_id), &mut c_id| {
                    p_id != evicted.source_id && c_id != evicted.source_id
                });
            }
        }
        self.sources.push_back(source);

        if let Some(link_key) = linked_to_parent {
            self.child_source_links.insert(link_key, source_id);
        }

        Some(source_id)
    }

    #[inline]
    pub fn notify_batch_hit(&mut self, template_hash: u64, slot_id: usize) {
        let Some(&ek) = self.active_edge_by_template.get(&(template_hash, slot_id)) else {
            return;
        };
        if let Some(state) = self.edges.get_mut(&ek) {
            if state.active_batch_prefetched > 0 {
                state.active_batch_consumed += 1;
                state.total_consumed_in_loop += 1;
                maybe_promote_ssthresh(state, &mut self.proven_ssthresh);
            }
        }
    }

    /// Proxy mode: the micro-buffer answered a lookup that no batch had fetched.
    pub fn observe_buffer_hit(
        &mut self,
        template_hash: u64,
        slot_id: usize,
        child_table: &str,
        slot_col_name: &str,
        non_target_params_hash: u64,
        key: &CompactKey,
    ) {
        let Some((src_idx, col_pos, ..)) =
            self.find_parent(child_table, slot_col_name, std::slice::from_ref(key), None)
        else {
            return;
        };
        let source = &self.sources[src_idx];
        let col = &source.columns[col_pos];
        let structural_key = StructuralLineageKey {
            parent_table_hash: fast_hash64(&source.table_name),
            parent_col_hash: fast_hash64(&col.col_name),
            child_template_hash: template_hash,
            child_slot_id: slot_id,
        };
        let init_window = self
            .proven_ssthresh
            .get(&structural_key)
            .map_or(SLOW_START_WINDOWS[0], |p| p.ssthresh.max(SLOW_START_WINDOWS[0]));
        let edge_key = EdgeKey {
            child_template_hash: template_hash,
            child_slot_id: slot_id,
            non_target_params_hash,
            parent_source_id: source.source_id,
            parent_col_pos: col_pos,
        };
        let state = self
            .edges
            .entry(edge_key)
            .or_insert_with(|| EdgeState::new(structural_key, init_window));
        state.seen_count += 1;
        state.total_consumed_in_loop += 1;
        if state.active_batch_prefetched > 0 {
            state.active_batch_consumed += 1;
            maybe_promote_ssthresh(state, &mut self.proven_ssthresh);
        }
    }

    /// Picks the tracked parent column a child key most plausibly came from: strongest FK
    /// affinity first, then the most recent result set.
    ///
    /// Audit mode passes the `overwrites` of the keys, and results they hide are left out. It also
    /// ignores [`AFFINITY_WEAK`] matches: with neither an id-shaped column nor matching FK naming,
    /// equal values are coincidence, not evidence of an N+1. The active proxy may still speculate on
    /// both, because every batched row set is keyed and answered by its own child key.
    fn find_parent(
        &self,
        child_table: &str,
        slot_col_name: &str,
        candidate_keys: &[CompactKey],
        overwrites: Option<&[(CompactKey, Overwrite)]>,
    ) -> Option<(usize, usize, CompactKey, u8)> {
        let min_tier = if overwrites.is_some() {
            AFFINITY_LOOSE
        } else {
            AFFINITY_WEAK
        };
        let mut best: Option<(u8, usize, usize, &CompactKey)> = None;
        'sources: for (src_idx, source) in self.sources.iter().enumerate().rev() {
            for (col_pos, col) in source.columns.iter().enumerate() {
                let Some(key) = candidate_keys
                    .iter()
                    .find(|k| k.family() == col.family && col.first_pos.contains_key(*k))
                else {
                    continue;
                };
                let tier =
                    fk_affinity_tier(&source.table_name, &col.col_name, child_table, slot_col_name);
                if tier >= min_tier
                    && best.is_none_or(|(b, ..)| tier > b)
                    && !source.is_hidden(col_pos, key, tier, overwrites.unwrap_or_default())
                {
                    best = Some((tier, src_idx, col_pos, key));
                    if tier == AFFINITY_EXACT {
                        break 'sources;
                    }
                }
            }
        }
        let (tier, src_idx, col_pos, key) = best?;

        // `orders.user_id` names `users`. Once a `users` result is tracked, an unrelated
        // `products.id` that merely contains the same small integer must not claim the lookup.
        if tier <= AFFINITY_ROLE
            && self.sources[src_idx].columns[col_pos]
                .col_name
                .eq_ignore_ascii_case("id")
            && self.sources.iter().any(|s| {
                s.columns.iter().any(|c| c.col_name.eq_ignore_ascii_case("id"))
                    && fk_affinity_tier(&s.table_name, "id", child_table, slot_col_name)
                        >= AFFINITY_PREFIXED
            })
        {
            return None;
        }
        Some((src_idx, col_pos, key.clone(), tier))
    }

    pub fn evaluate_miss_for_slot(
        &mut self,
        q: &MissedSlotQuery<'_>,
        micro_buffer: &mut MicroBuffer,
    ) -> (Option<BatchPlan>, Option<(u64, CompactKey)>) {
        if self.is_blacklisted(q.template_hash) {
            return (None, None);
        }

        let Some((src_idx, col_pos, matched_key, _)) =
            self.find_parent(q.child_table, q.slot_col_name, q.candidate_keys, None)
        else {
            return (None, None);
        };
        let label = self.label(src_idx, col_pos);
        let parent_source_id = self.sources[src_idx].source_id;

        let structural_key = StructuralLineageKey {
            parent_table_hash: fast_hash64(&self.sources[src_idx].table_name),
            parent_col_hash: fast_hash64(&self.sources[src_idx].columns[col_pos].col_name),
            child_template_hash: q.template_hash,
            child_slot_id: q.slot_id,
        };
        let proven_ssthresh_val = self
            .proven_ssthresh
            .get(&structural_key)
            .map(|p| p.ssthresh)
            .filter(|&w| w > SLOW_START_WINDOWS[0]);

        let edge_key = EdgeKey {
            child_template_hash: q.template_hash,
            child_slot_id: q.slot_id,
            non_target_params_hash: q.non_target_params_hash,
            parent_source_id,
            parent_col_pos: col_pos,
        };

        let (seen_count, window) = {
            let state = self.edges.entry(edge_key).or_insert_with(|| {
                EdgeState::new(
                    structural_key,
                    proven_ssthresh_val.unwrap_or(SLOW_START_WINDOWS[0]),
                )
            });
            state.seen_count += 1;
            (state.seen_count, state.next_window)
        };

        // Unproven templates (`ssthresh <= 8`) wait for iteration #2 (`seen_count >= 2`).
        // Proven high-utilization templates (`ssthresh > 8` + `has_template_meta`)
        // fast-open on iteration #1 (`seen_count >= 1`) when parent column has > 1 remaining keys!
        let parent_has_multiple = self.sources[src_idx].columns[col_pos].keys.len() > 1;
        let min_seen_to_trigger =
            if proven_ssthresh_val.is_some() && q.has_template_meta && parent_has_multiple { 1 } else { 2 };

        if seen_count < min_seen_to_trigger || !q.has_template_meta {
            if let Some(state) = self.edges.get_mut(&edge_key) {
                state.total_consumed_in_loop += 1;
            }
            return (None, Some((parent_source_id, matched_key)));
        }

        let window = window.clamp(SLOW_START_WINDOWS[0], SLOW_START_WINDOWS[SLOW_START_WINDOWS.len() - 1]);
        let source = &self.sources[src_idx];
        let col = &source.columns[col_pos];
        let start_idx = col.first_pos.get(&matched_key).copied().unwrap_or(0);

        let now = Instant::now();
        let mut batch_keys = Vec::with_capacity(window.min(col.keys.len() - start_idx));
        let mut seen_in_batch = HashSet::with_capacity(window);

        batch_keys.push(matched_key.clone());
        seen_in_batch.insert(matched_key.clone());

        let key_family = matched_key.family();
        for candidate in &col.keys[start_idx + 1..] {
            if batch_keys.len() >= window {
                break;
            }
            if seen_in_batch.contains(candidate) {
                continue;
            }
            let probe = BufferKey {
                template_hash: q.template_hash,
                non_target_params_hash: q.non_target_params_hash,
                result_format_tag: q.result_format_tag,
                key: candidate.clone(),
            };
            if micro_buffer.contains_fresh(&probe, now) {
                continue;
            }
            seen_in_batch.insert(candidate.clone());
            batch_keys.push(candidate.clone());
        }

        if let Some(state) = self.edges.get_mut(&edge_key) {
            // Advancing to the next window in the SAME loop implies the prior sub-window in this loop completed
            if !state.active_batch_closed && state.active_batch_prefetched > 0 {
                state.active_batch_closed = true;
                if state.active_batch_consumed * 2 >= state.active_batch_prefetched {
                    let prof = self
                        .proven_ssthresh
                        .entry(state.structural_key)
                        .or_insert(SsthreshProfile {
                            ssthresh: SLOW_START_WINDOWS[0],
                            full_util_streak: 0,
                        });
                    prof.full_util_streak = prof.full_util_streak.saturating_add(1);
                }
            }
            state.next_window = (window * 4).min(SLOW_START_WINDOWS[SLOW_START_WINDOWS.len() - 1]);
            state.active_batch_prefetched = batch_keys.len();
            state.active_batch_consumed = 1; // Current trigger query is immediately served!
            state.active_batch_closed = false;
            state.batch_opened_at = now;
            state.total_consumed_in_loop += 1;
            maybe_promote_ssthresh(state, &mut self.proven_ssthresh);
            self.active_edge_by_template
                .insert((q.template_hash, q.slot_id), edge_key);
        }

        let plan = BatchPlan {
            parent_source_id,
            parent_sql: label.sql,
            parent_table: label.table,
            parent_col_name: label.column,
            slot_id: q.slot_id,
            family: key_family,
            batch_keys,
        };
        (Some(plan), Some((parent_source_id, matched_key)))
    }
}

impl AuditLoop {
    fn new((source_id, col_pos): (u64, usize), tier: u8, label: ParentLabel, now: Instant) -> Self {
        Self {
            source_id,
            col_pos,
            tier,
            label,
            keys: HashSet::new(),
            last_at: now,
            fetched: HashSet::new(),
            fetched_at: now,
            room: 0,
            batches: 0,
            pending: Contribution::default(),
            reported: false,
        }
    }

    /// Simulates a batch: this key and those that follow it in the parent, `window` at most.
    /// Returns how many there are.
    fn fetch(&mut self, source: Option<&LineageSource>, key: &CompactKey, window: usize, now: Instant) -> usize {
        self.batches += 1;
        self.fetched_at = now;
        let col = source.map(|s| &s.columns[self.col_pos]);
        let start = col.and_then(|c| c.first_pos.get(key)).map_or(usize::MAX, |at| at + 1);
        let mut size = 1;
        for next in col.and_then(|c| c.keys.get(start..)).unwrap_or_default() {
            if size >= window {
                break;
            }
            size += usize::from(!self.keys.contains(next) && self.fetched.insert(next.clone()));
        }
        size
    }
}

impl LineageSource {
    /// Whether a loop can go over these rows. Single rows that a child query returned for the same key,
    /// one at a time, are no list. One row for each row of a list is.
    fn is_list(&self) -> bool {
        self.largest_result > 1 || self.read_for.len() >= MIN_DISTINCT_KEYS
    }

    /// Whether the run wrote `key` itself after this result was read.
    fn is_hidden(&self, col_pos: usize, key: &CompactKey, tier: u8, overwrites: &[(CompactKey, Overwrite)]) -> bool {
        let parent = (&*self.table_name, &*self.columns[col_pos].col_name);
        overwrites.iter().any(|(k, o)| k == key && o.hides(key, parent, tier, self.read_at))
    }

    fn label(&self, col_pos: usize) -> ParentLabel {
        ParentLabel {
            sql: self.origin_sql.clone(),
            table: self.table_name.clone(),
            column: self.columns[col_pos].col_name.clone(),
        }
    }
}

/// Sources are stored in the order of their ids.
fn source_by_id(sources: &VecDeque<LineageSource>, source_id: u64) -> Option<&LineageSource> {
    sources
        .binary_search_by_key(&source_id, |s| s.source_id)
        .ok()
        .map(|i| &sources[i])
}

#[inline]
fn maybe_promote_ssthresh(
    state: &EdgeState,
    proven: &mut HashMap<StructuralLineageKey, SsthreshProfile>,
) {
    if state.active_batch_prefetched == 0
        || state.active_batch_consumed * 2 < state.active_batch_prefetched
    {
        return;
    }
    if state.total_consumed_in_loop >= 96 {
        let prof = proven.entry(state.structural_key).or_insert(SsthreshProfile {
            ssthresh: SLOW_START_WINDOWS[0],
            full_util_streak: 0,
        });
        prof.ssthresh = SLOW_START_WINDOWS[3]; // 512
    } else if state.total_consumed_in_loop >= 20 {
        let prof = proven.entry(state.structural_key).or_insert(SsthreshProfile {
            ssthresh: SLOW_START_WINDOWS[0],
            full_util_streak: 0,
        });
        let target = if prof.full_util_streak >= 2 && state.total_consumed_in_loop >= 48 {
            SLOW_START_WINDOWS[3] // 512 after sustained multi-loop full consumption
        } else {
            SLOW_START_WINDOWS[2] // 128
        };
        prof.ssthresh = prof.ssthresh.max(target);
    }
}

/// Evaluates an active prefetched batch window when closed; applies TCP Reno multiplicative decrease
/// (`ssthresh = (ssthresh / 2).max(8)`) and returns `true` if `prefetched >= 16` and `< 50%` consumed.
#[inline]
fn finalize_edge_window(
    state: &mut EdgeState,
    proven: &mut HashMap<StructuralLineageKey, SsthreshProfile>,
) -> bool {
    if state.active_batch_closed || state.active_batch_prefetched == 0 {
        return false;
    }
    state.active_batch_closed = true;
    let prefetched = state.active_batch_prefetched;
    let consumed = state.active_batch_consumed;

    if prefetched >= 16 && (consumed as f64 / prefetched as f64) < 0.50 {
        let cur = proven
            .get(&state.structural_key)
            .map_or(prefetched, |p| p.ssthresh.max(prefetched));
        let halved = (cur / 2).max(SLOW_START_WINDOWS[0]);
        proven.insert(
            state.structural_key,
            SsthreshProfile {
                ssthresh: halved,
                full_util_streak: 0,
            },
        );
        return true;
    }

    if consumed * 2 >= prefetched {
        if let Some(prof) = proven.get_mut(&state.structural_key) {
            prof.full_util_streak = prof.full_util_streak.saturating_add(1);
        }
    }
    false
}

fn append_rows_to_source(source: &mut LineageSource, data_rows: &[Bytes]) {
    source.largest_result = source.largest_result.max(data_rows.len());
    let specs = &source.selected_specs;
    let cols = &mut source.columns;
    for row_payload in data_rows {
        if source.row_count >= MAX_LINEAGE_ROWS_PER_SOURCE {
            break;
        }
        source.row_count += 1;
        let _ = scan_datarow_selected_columns(row_payload, specs, |lineage_pos, ck| {
            let col = &mut cols[lineage_pos];
            let pos = col.keys.len();
            col.first_pos.entry(ck.clone()).or_insert(pos);
            col.keys.push(ck);
        });
    }
}

pub(crate) fn extract_primary_table_name(sql: &str) -> String {
    let mut tokens = sql.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("from") {
            if let Some(raw_tbl) = tokens.next() {
                return raw_tbl
                    .trim_matches(|c: char| c == '"' || c == ';' || c == '(' || c == ')')
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .trim_matches('"')
                    .to_ascii_lowercase();
            }
        }
    }
    String::new()
}

/// How strongly a `parent.col -> child.col` pair looks like a foreign key, strongest first.
/// Tiers only rank candidate parents; a match also needs the child key to be present in the
/// parent column.
///
/// FK column names the parent table: `orders.id -> order_items.order_id`.
pub(crate) const AFFINITY_EXACT: u8 = 6;
/// FK column names the parent table minus a prefix: `api_check.id -> api_flip.check_id`.
pub(crate) const AFFINITY_PREFIXED: u8 = 5;
/// Both sides carry the same FK: `order_items.order_id -> shipping_events.order_id`.
const AFFINITY_SHARED: u8 = 4;
/// FK named after its role: `api_check.id -> api_ping.owner_id`, `item.owner_id -> user.id`.
pub(crate) const AFFINITY_ROLE: u8 = 3;
/// Self-table lookups (trees, re-reads by primary key) and FKs without an underscore (`authorId`).
pub(crate) const AFFINITY_LOOSE: u8 = 2;
/// The columns do not look like a key pair (`products.stock -> orders.id`).
const AFFINITY_WEAK: u8 = 1;
/// Known mismatch: two different entities' ids.
const AFFINITY_NONE: u8 = 0;

pub(crate) fn fk_affinity_tier(
    parent_table: &str,
    parent_col: &str,
    child_table: &str,
    child_col: &str,
) -> u8 {
    let pc = parent_col.to_ascii_lowercase();
    let cc = child_col.to_ascii_lowercase();
    let tables_known = !parent_table.is_empty() && !child_table.is_empty();
    let same_table = tables_known && parent_table == child_table;
    // Role-named FKs carry no table name, so they only count between two different known tables.
    let role = if tables_known && !same_table {
        AFFINITY_ROLE
    } else {
        AFFINITY_LOOSE
    };

    match (pc.as_str(), cc.as_str()) {
        ("id", "id") if same_table => return AFFINITY_LOOSE,
        ("id", "id") if tables_known => return AFFINITY_NONE,
        ("id", "id") => return AFFINITY_WEAK,
        _ => {}
    }
    let fk_to_id = |fk: &str, table: &str| {
        let (base, unnamed) = if let Some(base) = fk.strip_suffix("_id") {
            (base, role)
        } else if let Some(base) = fk.strip_suffix("id") {
            (base, AFFINITY_LOOSE)
        } else {
            (fk, AFFINITY_WEAK)
        };
        table_name_affinity(base, table).unwrap_or(unnamed)
    };
    if pc == "id" {
        return fk_to_id(&cc, parent_table);
    }
    if cc == "id" {
        // `SELECT "user".id AS user_id` is the table's own primary key under an alias.
        return fk_to_id(&pc, child_table).min(if same_table {
            AFFINITY_LOOSE
        } else {
            AFFINITY_EXACT
        });
    }

    match (pc.ends_with("_id"), cc.ends_with("_id")) {
        (true, true) if pc == cc => AFFINITY_SHARED,
        (true, true) => AFFINITY_NONE,
        _ if pc == cc => AFFINITY_ROLE,
        (true, false) | (false, true) => AFFINITY_WEAK,
        // Same convention for other key columns: `users.uuid -> posts.user_uuid`.
        (false, false) => strip_key_suffix(&cc, &pc)
            .and_then(|base| table_name_affinity(base, parent_table))
            .or_else(|| {
                strip_key_suffix(&pc, &cc).and_then(|base| table_name_affinity(base, child_table))
            })
            .unwrap_or(AFFINITY_WEAK),
    }
}

/// Whether a lookup reads rows of the parent again by the column the parent listed them by:
/// `users.id -> users.id`. A primary key may be listed under an alias, `users.id AS user_id`.
/// A self-referencing key (`categories.id -> categories.parent_id`) is another column.
pub(crate) fn is_same_column(parent_table: &str, parent_col: &str, child_table: &str, child_col: &str) -> bool {
    if parent_table.is_empty() || parent_table != child_table {
        return false;
    }
    let pc = parent_col.to_ascii_lowercase();
    pc.eq_ignore_ascii_case(child_col)
        || child_col.eq_ignore_ascii_case("id")
            && pc.strip_suffix("_id").is_some_and(|base| {
                singular_forms(&parent_table.to_ascii_lowercase()).iter().any(|form| form == base)
            })
}

/// Whether a role-named FK and a table end in the same word, although that word is only part of the
/// table's last one: `group_id` and `ipam_fhrpgroup`. Too weak to be a match by itself.
fn name_hint(child_col: &str, parent_table: &str) -> bool {
    let col = child_col.to_ascii_lowercase();
    let word = col.strip_suffix("_id").unwrap_or(&col).rsplit('_').next().unwrap_or("");
    word.len() >= 4 && singular_forms(&parent_table.to_ascii_lowercase()).iter().any(|t| t.ends_with(word))
}

/// `strip_key_suffix("user_uuid", "uuid") == Some("user")`.
fn strip_key_suffix<'a>(fk_col: &'a str, key_col: &str) -> Option<&'a str> {
    fk_col.strip_suffix(key_col)?.strip_suffix('_')
}

/// Whether an FK column's base name refers to `table`: `order` to `orders` or `shop_orders`.
pub(crate) fn names_table(base: &str, table: &str) -> bool {
    table_name_affinity(base, table).is_some()
}

/// Whether an FK column's base name (`order` in `order_id`) refers to `table`, either in full or
/// with leading `_`-separated prefixes removed (`zz_orders`, Django's `app_model`).
fn table_name_affinity(base: &str, table: &str) -> Option<u8> {
    let names = |t: &str| {
        singular_forms(t).iter().any(|form| {
            base.strip_suffix(form.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('_'))
        })
    };
    if table.is_empty() {
        return None;
    }
    if names(table) {
        return Some(AFFINITY_EXACT);
    }
    table
        .match_indices('_')
        .map(|(i, _)| &table[i + 1..])
        .any(|t| !t.is_empty() && names(t))
        .then_some(AFFINITY_PREFIXED)
}

/// Candidate singular spellings of a table name, including the name itself.
fn singular_forms(table: &str) -> Vec<String> {
    const IRREGULAR: [(&str, &str); 3] =
        [("people", "person"), ("children", "child"), ("men", "man")];
    let mut forms = vec![table.to_owned()];
    for (plural, singular) in IRREGULAR {
        if let Some(stem) = table.strip_suffix(plural) {
            forms.push(format!("{stem}{singular}"));
        }
    }
    if let Some(stem) = table.strip_suffix("ies") {
        forms.push(format!("{stem}y"));
    }
    for suffix in ["es", "s"] {
        if let Some(stem) = table.strip_suffix(suffix).filter(|s| !s.is_empty()) {
            forms.push(stem.to_owned());
        }
    }
    forms
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use crate::buffer::RESULT_FMT_ALL_TEXT;
    use rowtrap_wire::{FieldDescriptor, OID_INT8};

    fn make_int_rd(col_name: &str) -> RowDescription {
        RowDescription::from_fields(vec![FieldDescriptor {
            name: col_name.to_owned(),
            table_oid: 100,
            col_attr_num: 1,
            type_oid: OID_INT8,
            type_size: 8,
            type_modifier: -1,
            format_code: 0,
        }])
    }

    fn make_1col_row(val: Option<&[u8]>) -> Bytes {
        let mut b = BytesMut::new();
        b.put_i16(1);
        match val {
            None => b.put_i32(-1),
            Some(s) => {
                b.put_i32(s.len() as i32);
                b.put_slice(s);
            }
        }
        b.freeze()
    }

    #[test]
    fn only_a_reread_is_the_same_column() {
        for (parent, child) in [("id", "id"), ("ID", "id"), ("user_id", "user_id"), ("user_id", "id"), ("parent_id", "parent_id")] {
            assert!(is_same_column("users", parent, "users", child), "{parent} -> {child}");
        }
        // Self-references, also those that contain the table's name.
        for (parent, child) in [("id", "parent_id"), ("manager_id", "id"), ("parent_user_id", "id"), ("id", "parent_user_id")] {
            assert!(!is_same_column("users", parent, "users", child), "{parent} -> {child}");
        }
        assert!(!is_same_column("users", "id", "orders", "id"));
        assert!(!is_same_column("", "id", "", "id"));
    }

    #[test]
    fn test_adaptive_slow_start_windows_and_null_dedup() {
        let mut detector = WaterfallDetector::new();
        let mut buffer = MicroBuffer::default();
        let rd = make_int_rd("id");

        let mut rows = Vec::new();
        for i in 1..=60 {
            if i == 3 {
                rows.push(make_1col_row(None));
            }
            rows.push(make_1col_row(Some(i.to_string().as_bytes())));
            if i == 5 {
                rows.push(make_1col_row(Some(b"5")));
            }
        }
        let origin: Arc<str> = Arc::from("SELECT id FROM orders");
        detector.record_result_rows(&origin, "orders", &rd, &rows, None);

        let k1 = [CompactKey::Int(1)];
        let (plan1, matched1) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 777,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &k1,
                has_template_meta: false,
            },
            &mut buffer,
        );
        assert!(plan1.is_none());
        assert!(matched1.is_some());

        let k2 = [CompactKey::Int(2)];
        let (plan2, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 777,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &k2,
                has_template_meta: true,
            },
            &mut buffer,
        );
        let p2 = plan2.expect("iteration #2 must trigger batch");
        assert_eq!(p2.batch_keys.len(), 8);
        assert_eq!(
            p2.batch_keys,
            (2..=9).map(CompactKey::Int).collect::<Vec<_>>()
        );

        let k10 = [CompactKey::Int(10)];
        let (plan3, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 777,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &k10,
                has_template_meta: true,
            },
            &mut buffer,
        );
        let p3 = plan3.expect("stage 1 must trigger window=32");
        assert_eq!(p3.batch_keys.len(), 32);
        assert_eq!(p3.batch_keys[0], CompactKey::Int(10));
        assert_eq!(p3.batch_keys[31], CompactKey::Int(41));
    }

    #[test]
    fn test_fk_affinity_tiers() {
        let t = fk_affinity_tier;
        // Table-named FKs, both directions, with irregular plurals.
        assert_eq!(t("orders", "id", "order_items", "order_id"), AFFINITY_EXACT);
        assert_eq!(t("order_items", "product_id", "products", "id"), AFFINITY_EXACT);
        assert_eq!(t("orders", "referrer_user_id", "users", "id"), AFFINITY_EXACT);
        assert_eq!(t("categories", "id", "items", "category_id"), AFFINITY_EXACT);
        assert_eq!(t("people", "id", "addresses", "person_id"), AFFINITY_EXACT);
        assert_eq!(t("contacts", "address_id", "addresses", "id"), AFFINITY_EXACT);
        // Prefixed tables (renames, Django `app_model`).
        assert_eq!(t("zz_orders", "id", "zz_items", "order_id"), AFFINITY_PREFIXED);
        assert_eq!(t("api_check", "id", "api_flip", "check_id"), AFFINITY_PREFIXED);
        // Role-named FKs, both directions.
        for fk in ["owner_id", "author_id", "parent_id", "created_by_id"] {
            assert_eq!(t("api_check", "id", "api_ping", fk), AFFINITY_ROLE);
            assert_eq!(t("item", fk, "user", "id"), AFFINITY_ROLE);
        }
        assert_eq!(
            t("order_items", "order_id", "shipping_events", "order_id"),
            AFFINITY_SHARED
        );
        assert_eq!(t("users", "uuid", "posts", "user_uuid"), AFFINITY_EXACT);
        // Re-reads of a table by its own primary key, aliased or not, and self-referencing trees.
        assert_eq!(t("accounts_profile", "id", "accounts_profile", "id"), AFFINITY_LOOSE);
        assert_eq!(t("user", "user_id", "user", "id"), AFFINITY_LOOSE);
        assert_eq!(t("categories", "id", "categories", "parent_id"), AFFINITY_LOOSE);
        // FKs without an underscore (camelCase is folded to lower case by the SQL analyzer).
        assert_eq!(t("User", "id", "Post", "authorid"), AFFINITY_LOOSE);
        assert_eq!(t("orders", "id", "lines", "orderid"), AFFINITY_EXACT);
        assert_eq!(t("orders", "customer", "customers", "id"), AFFINITY_EXACT);
        // Different entities' ids, and columns with no FK shape at all.
        assert_eq!(t("products", "id", "orders", "id"), AFFINITY_NONE);
        assert_eq!(t("order_items", "product_id", "orders", "user_id"), AFFINITY_NONE);
        assert_eq!(t("products", "stock", "orders", "id"), AFFINITY_WEAK);
        assert_eq!(t("products", "id", "orders", "quantity"), AFFINITY_WEAK);
        assert_eq!(t("orders", "legacy_ref", "shipments", "order_code"), AFFINITY_WEAK);
        assert_eq!(
            t("django_migrations", "app", "django_content_type", "app_label"),
            AFFINITY_WEAK
        );
    }

    fn record_ids(d: &mut WaterfallDetector, table: &str, col: &str, ids: &[i64]) {
        let rows: Vec<Bytes> = ids
            .iter()
            .map(|i| make_1col_row(Some(i.to_string().as_bytes())))
            .collect();
        let sql: Arc<str> = Arc::from(format!("SELECT {col} FROM {table}"));
        d.record_result_rows(&sql, table, &make_int_rd(col), &rows, None);
    }

    /// Runs one child lookup per key and returns the batches the proxy would send.
    fn planned(d: &mut WaterfallDetector, child_table: &str, child_col: &str, keys: &[i64]) -> Vec<BatchPlan> {
        let mut buffer = MicroBuffer::default();
        keys.iter()
            .filter_map(|&k| {
                d.evaluate_miss_for_slot(
                    &MissedSlotQuery {
                        template_hash: 4242,
                        slot_id: 0,
                        child_table,
                        slot_col_name: child_col,
                        non_target_params_hash: 0,
                        result_format_tag: RESULT_FMT_ALL_TEXT,
                        candidate_keys: &[CompactKey::Int(k)],
                        has_template_meta: true,
                    },
                    &mut buffer,
                )
                .0
            })
            .collect()
    }

    /// Runs one child lookup per key in audit mode and returns what they add to which chain.
    fn counted(d: &mut WaterfallDetector, child_table: &str, child_col: &str, keys: &[i64]) -> Vec<(ParentLabel, Contribution)> {
        keys.iter()
            .filter_map(|&k| {
                let lookup = AuditLookup {
                    template_hash: 4242,
                    slot_id: 0,
                    non_target_params_hash: 0,
                    child_table,
                    child_column: child_col,
                    keys: &[CompactKey::Int(k)],
                };
                let found = d.count_lookup(&lookup, Duration::from_secs(60))?;
                d.report_lookup(&found, false)
            })
            .collect()
    }

    fn total(counted: &[(ParentLabel, Contribution)]) -> Contribution {
        counted.iter().fold(Contribution::default(), |mut sum, (_, amounts)| {
            sum += *amounts;
            sum
        })
    }

    #[test]
    fn test_real_world_fk_names_are_detected() {
        for (parent, parent_col, child, child_col) in [
            ("zz_orders", "id", "zz_items", "order_id"),
            ("api_check", "id", "api_ping", "owner_id"),
            ("item", "owner_id", "user", "id"),
            ("categories", "id", "items", "category_id"),
            ("people", "id", "phones", "person_id"),
            ("posts", "id", "comments", "parent_id"),
            ("categories", "id", "categories", "parent_id"),
        ] {
            let mut d = WaterfallDetector::new();
            record_ids(&mut d, parent, parent_col, &[11, 12, 13, 14]);
            let label = format!("{parent}.{parent_col} -> {child}.{child_col}");
            let found = counted(&mut d, child, child_col, &[11, 12, 13]);
            let parents: Vec<_> = found.iter().map(|(p, _)| (&*p.table, &*p.column)).collect();
            assert_eq!(parents, [(parent, parent_col)], "{label}");
            let plans = planned(&mut d, child, child_col, &[11, 12]);
            assert_eq!(plans.len(), 1, "{label}");
            assert_eq!((&*plans[0].parent_table, &*plans[0].parent_col_name), (parent, parent_col), "{label}");
            assert_eq!(plans[0].batch_keys, [12, 13, 14].map(CompactKey::Int), "{label}");
        }
    }

    #[test]
    fn test_single_row_refetch_is_not_a_chain() {
        // Django `refresh_from_db()` and SQLAlchemy `session.get()` (primary key aliased).
        for (table, col) in [("accounts_profile", "id"), ("user", "user_id")] {
            let mut d = WaterfallDetector::new();
            record_ids(&mut d, table, col, &[660, 661, 662]);
            assert!(counted(&mut d, table, "id", &[660, 660, 660, 660]).is_empty());
        }
        // The same row through a genuine FK is still only one parent key.
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "item", "owner_id", &[7, 7, 7]);
        assert!(counted(&mut d, "user", "id", &[7, 7, 7]).is_empty());
    }

    #[test]
    fn test_incidental_value_overlap_is_not_a_chain() {
        // No FK shape: ignored by audit even with several distinct matching values.
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "django_migrations", "app", &[1, 2, 3, 4]);
        assert!(
            counted(&mut d, "django_content_type", "app_label", &[1, 2, 3]).is_empty()
        );
        // Different entities' primary keys.
        record_ids(&mut d, "products", "id", &[1, 2, 3, 4]);
        assert!(counted(&mut d, "orders", "id", &[1, 2, 3]).is_empty());
    }

    #[test]
    fn test_fk_name_resolving_to_a_tracked_table_beats_other_ids() {
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "users", "id", &[1, 2, 3, 4]);
        record_ids(&mut d, "products", "id", &[1, 2, 3, 4, 5, 6, 7]); // more recent
        let found = counted(&mut d, "orders", "user_id", &[1, 2, 3]);
        assert_eq!(found.len(), 1);
        assert_eq!(&*found[0].0.table, "users");
        // Keys only `products.id` holds are not attributed to it: the column names `users`.
        assert!(counted(&mut d, "orders", "user_id", &[5, 6, 7]).is_empty());
    }

    #[test]
    fn test_child_rows_do_not_hijack_role_named_parent() {
        // Fresh test databases reuse small ids everywhere: the child's own rows (ids 1..4) overlap
        // the parent keys, and are more recent. The real parent must still win.
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "api_check", "id", &[1, 2, 3, 4]);
        record_ids(&mut d, "api_ping", "id", &[1, 2, 3, 4]);
        let found = counted(&mut d, "api_ping", "owner_id", &[1, 2, 3]);
        assert_eq!(found.len(), 1);
        assert_eq!(&*found[0].0.table, "api_check");
    }

    /// Runs the lookups in audit mode and returns the parent credited last, plus the moves.
    fn credited(d: &mut WaterfallDetector, child_col: &str, keys: &[i64]) -> (String, Vec<Reattribution>) {
        let found = counted(d, "ipam_ipaddress", child_col, keys);
        let moves = d.take_reattributions();
        let label = moves.last().map(|m| m.to.table.clone());
        (label.unwrap_or_else(|| found.last().expect("a chain").0.table.clone()).to_string(), moves)
    }

    #[test]
    fn test_small_id_collisions_are_credited_to_the_parent_that_fits() {
        let few: Vec<i64> = (1..=5).collect();
        let many: Vec<i64> = (1..=40).collect();
        // (unrelated ids, unrelated table read last, FK column)
        for (ids, last, col) in [
            (&few, false, "assigned_object_id"),
            (&many, false, "assigned_object_id"),
            (&many, true, "assigned_object_id"),
            (&few, true, "group_id"),
        ] {
            let mut d = WaterfallDetector::new();
            if !last {
                record_ids(&mut d, "dcim_interface", "id", ids);
            }
            record_ids(&mut d, "ipam_fhrpgroup", "id", &few);
            if last {
                record_ids(&mut d, "dcim_interface", "id", ids);
            }
            assert_eq!(credited(&mut d, col, &few).0, "ipam_fhrpgroup", "{} ids, last={last}, {col}", ids.len());
        }
    }

    #[test]
    fn test_recency_decides_when_nothing_else_does() {
        // Both tables fit and the column names neither: the most recent one, as before.
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "ipam_fhrpgroup", "id", &[1, 2, 3]);
        record_ids(&mut d, "dcim_interface", "id", &[1, 2, 3]);
        let (parent, moves) = credited(&mut d, "assigned_object_id", &[1, 2, 3]);
        assert_eq!((parent.as_str(), moves.len()), ("dcim_interface", 0));

        // A loop that stops early must not be credited to a small table read long ago.
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "tags", "id", &[1, 2, 3]);
        for i in 0..FIT_NEIGHBOURS as i64 {
            record_ids(&mut d, &format!("other_{i}"), "id", &[900 + i]);
        }
        record_ids(&mut d, "dcim_interface", "id", &(1..=40).collect::<Vec<_>>());
        assert_eq!(credited(&mut d, "assigned_object_id", &[1, 2, 3]).0, "dcim_interface");
    }

    #[test]
    fn test_one_burst_is_not_split_between_two_parents() {
        // `dcim_interface` holds the first keys only, so it cannot be the parent of the loop.
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "ipam_fhrpgroup", "id", &[1, 2, 3, 4, 5, 6]);
        record_ids(&mut d, "dcim_interface", "id", &[1, 2, 3]);
        let (parent, moves) = credited(&mut d, "assigned_object_id", &[1, 2, 3, 4, 5, 6]);
        assert_eq!((parent.as_str(), moves.len()), ("ipam_fhrpgroup", 1));
        assert_eq!(&*moves[0].from.table, "dcim_interface");
        let moved = moves[0].amounts;
        assert_eq!((moved.first_lookups, moved.batches, moved.observed), (1, 1, 2));
    }

    #[test]
    fn test_keys_that_name_their_table_are_never_moved() {
        // Baselines hold these chains, so the most recent parent query stays the one reported.
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "orders", "id", &[1, 2, 3]);
        let recent: Arc<str> = Arc::from("SELECT id FROM orders WHERE status = $1");
        let rows: Vec<Bytes> = (1..=40).map(|i: i64| make_1col_row(Some(i.to_string().as_bytes()))).collect();
        d.record_result_rows(&recent, "orders", &make_int_rd("id"), &rows, None);
        let found = counted(&mut d, "order_items", "order_id", &[1, 2, 3]);
        assert!(found.iter().all(|(p, _)| p.sql == recent) && !found.is_empty());
        assert!(d.take_reattributions().is_empty() && d.audit_bursts.is_empty());
    }

    #[test]
    fn test_proxy_mode_ignores_burst_scoring() {
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "ipam_fhrpgroup", "id", &[1, 2, 3]);
        record_ids(&mut d, "dcim_interface", "id", &(1..=40).collect::<Vec<_>>());
        let plans = planned(&mut d, "ipam_ipaddress", "assigned_object_id", &[1, 2, 3]);
        assert_eq!(&*plans[0].parent_table, "dcim_interface");
        assert!(d.audit_bursts.is_empty() && d.take_reattributions().is_empty());
    }

    #[test]
    fn test_bursts_are_bounded() {
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "tags", "id", &[1, 2, 3]);
        for slot in 0..3 * MAX_AUDIT_BURSTS {
            d.attribute_burst((1, slot, 0), ("links", "target_id"), &CompactKey::Int(1), (0, 0, AFFINITY_ROLE), &[]);
        }
        assert!(d.audit_bursts.len() <= MAX_AUDIT_BURSTS);
    }

    #[test]
    fn every_key_counts_once_in_a_loop() {
        let ids: Vec<i64> = (1..=50).collect();
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "orders", "id", &ids);
        // One query, then batches of 8, 32 and 9.
        let sum = total(&counted(&mut d, "lines", "order_id", &ids));
        assert_eq!((sum.first_lookups, sum.batches, sum.observed, sum.eliminated), (1, 3, 49, 46));
        assert!(counted(&mut d, "lines", "order_id", &ids).is_empty(), "nothing new");

        // The next loop over the same rows counts again.
        assert!(d.end_loops());
        let sum = total(&counted(&mut d, "lines", "order_id", &[1, 2, 2, 1, 3, 1, 2, 3]));
        assert_eq!((sum.first_lookups, sum.batches, sum.observed, sum.eliminated), (1, 1, 2, 1));

        // Never three different keys in one loop.
        for keys in [[7, 7, 7, 7], [7, 8, 7, 8]] {
            d.end_loops();
            assert!(counted(&mut d, "lines", "order_id", &keys).is_empty(), "{keys:?}");
        }
    }

    #[test]
    fn a_pause_ends_batches_but_not_the_loop() {
        let mut d = WaterfallDetector::new();
        record_ids(&mut d, "orders", "id", &[1, 2, 3, 4, 5, 6]);
        assert!(counted(&mut d, "lines", "order_id", &[1, 2]).is_empty());
        d.note_pause();
        let sum = total(&counted(&mut d, "lines", "order_id", &[3, 4]));
        assert_eq!((sum.first_lookups, sum.batches, sum.observed), (1, 2, 3));
    }

    #[test]
    fn test_tcp_reno_ssthresh_multiplicative_decrease() {
        let mut detector = WaterfallDetector::new();
        let mut buffer = MicroBuffer::default();
        let rd = make_int_rd("id");
        let origin: Arc<str> = Arc::from("SELECT id FROM orders");

        // Promote ssthresh to 512 via a full 100-row consumption loop
        let rows_100: Vec<Bytes> = (1..=100)
            .map(|i| make_1col_row(Some(i.to_string().as_bytes())))
            .collect();
        detector.record_result_rows(&origin, "orders", &rd, &rows_100, None);
        let k1 = [CompactKey::Int(1)];
        let _ = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 999,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &k1,
                has_template_meta: true,
            },
            &mut buffer,
        );
        for k in [2i64, 10, 42] {
            let key_arr = [CompactKey::Int(k)];
            let (plan_opt, _) = detector.evaluate_miss_for_slot(
                &MissedSlotQuery {
                    template_hash: 999,
                    slot_id: 0,
                    child_table: "order_items",
                    slot_col_name: "order_id",
                    non_target_params_hash: 0,
                    result_format_tag: RESULT_FMT_ALL_TEXT,
                    candidate_keys: &key_arr,
                    has_template_meta: true,
                },
                &mut buffer,
            );
            let p = plan_opt.expect("must batch");
            for _ in 1..p.batch_keys.len() {
                detector.notify_batch_hit(999, 0);
            }
        }
        assert_eq!(detector.take_demotions(), 0);

        // Early-break Request #1: 500-row parent, app breaks at #4 -> prefetches 500, consumes 4 (< 50%)
        let rows_500_a: Vec<Bytes> = (1001..=1500)
            .map(|i| make_1col_row(Some(i.to_string().as_bytes())))
            .collect();
        detector.record_result_rows(&origin, "orders", &rd, &rows_500_a, None);
        let ka = [CompactKey::Int(1001)];
        let (plan_eb1, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 999,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &ka,
                has_template_meta: true,
            },
            &mut buffer,
        );
        let eb1 = plan_eb1.expect("promoted ssthresh=512 fast-opens on item #1");
        assert_eq!(eb1.batch_keys.len(), 500);
        for _ in 0..3 {
            detector.notify_batch_hit(999, 0); // total 4 keys consumed out of 500
        }

        // Early-break Request #2: new 500-row parent closes Request #1's window -> halves 512 -> 256!
        let rows_500_b: Vec<Bytes> = (2001..=2500)
            .map(|i| make_1col_row(Some(i.to_string().as_bytes())))
            .collect();
        detector.record_result_rows(&origin, "orders", &rd, &rows_500_b, None);
        assert_eq!(detector.take_demotions(), 1);

        let kb = [CompactKey::Int(2001)];
        let (plan_eb2, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 999,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &kb,
                has_template_meta: true,
            },
            &mut buffer,
        );
        let eb2 = plan_eb2.expect("stepped-down ssthresh=256");
        assert_eq!(eb2.batch_keys.len(), 256);

        // Closing Request #2 via barrier halves again: 256 -> 128!
        detector.close_all_open_windows();
        assert_eq!(detector.take_demotions(), 1);
    }
}
