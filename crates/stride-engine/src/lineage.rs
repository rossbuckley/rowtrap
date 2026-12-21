use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use stride_ast::fast_hash64;
use stride_wire::{
    CompactKey, KeyFamily, RowDescription, SelectedColSpec, scan_datarow_selected_columns,
};

use crate::buffer::{BufferKey, MicroBuffer};

pub const MAX_LINEAGE_SOURCES: usize = 64;
pub const MAX_LINEAGE_ROWS_PER_SOURCE: usize = 4096;
pub const SLOW_START_WINDOWS: [usize; 4] = [8, 32, 128, 512];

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
    pub row_count: usize,
    pub is_child_waterfall_stream: bool,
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
    audit_open_batch_credit: usize,
    structural_key: StructuralLineageKey,
    total_consumed_in_loop: usize,
    active_batch_prefetched: usize,
    active_batch_consumed: usize,
    active_batch_closed: bool,
    batch_opened_at: Instant,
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

#[derive(Debug, Clone)]
pub struct MatchedParentRef {
    pub parent_source_id: u64,
    pub parent_sql: Arc<str>,
    pub parent_col_name: Arc<str>,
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
    pub is_audit_mode: bool,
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
}

impl Default for WaterfallDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl WaterfallDetector {
    pub fn new() -> Self {
        Self {
            next_source_id: 1,
            sources: VecDeque::with_capacity(MAX_LINEAGE_SOURCES),
            edges: HashMap::new(),
            active_edge_by_template: HashMap::new(),
            proven_ssthresh: HashMap::new(),
            pending_demotions: 0,
            child_source_links: HashMap::new(),
            blacklisted_templates: HashSet::new(),
        }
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
            row_count: 0,
            is_child_waterfall_stream: linked_to_parent.is_some(),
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

    pub fn observe_buffer_hit(
        &mut self,
        template_hash: u64,
        slot_id: usize,
        child_table: &str,
        slot_col_name: &str,
        non_target_params_hash: u64,
        key: &CompactKey,
    ) -> Option<MatchedParentRef> {
        let key_family = key.family();
        for tier in [4u8, 3, 2, 1] {
            for source in self.sources.iter().rev() {
                for (col_pos, col) in source.columns.iter().enumerate() {
                    if col.family == key_family
                        && fk_affinity_tier(
                            &source.table_name,
                            &col.col_name,
                            child_table,
                            slot_col_name,
                        ) == tier
                        && col.first_pos.contains_key(key)
                    {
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
                        let state = self.edges.entry(edge_key).or_insert(EdgeState {
                            seen_count: 0,
                            next_window: init_window,
                            audit_open_batch_credit: 0,
                            structural_key,
                            total_consumed_in_loop: 0,
                            active_batch_prefetched: 0,
                            active_batch_consumed: 0,
                            active_batch_closed: true,
                            batch_opened_at: Instant::now(),
                        });
                        state.seen_count += 1;
                        state.total_consumed_in_loop += 1;
                        if state.active_batch_prefetched > 0 {
                            state.active_batch_consumed += 1;
                            maybe_promote_ssthresh(state, &mut self.proven_ssthresh);
                        }
                        return Some(MatchedParentRef {
                            parent_source_id: source.source_id,
                            parent_sql: source.origin_sql.clone(),
                            parent_col_name: col.col_name.clone(),
                        });
                    }
                }
            }
        }
        None
    }

    pub fn evaluate_miss_for_slot(
        &mut self,
        q: &MissedSlotQuery<'_>,
        micro_buffer: &mut MicroBuffer,
    ) -> (
        Option<BatchPlan>,
        Option<(u64, CompactKey)>,
        Option<MatchedParentRef>,
    ) {
        if self.is_blacklisted(q.template_hash) {
            return (None, None, None);
        }

        let mut best_match: Option<(u64, usize, usize, CompactKey)> = None;

        'outer: for tier in [4u8, 3, 2, 1] {
            for (src_rev_idx, source) in self.sources.iter().enumerate().rev() {
                for (col_pos, col) in source.columns.iter().enumerate() {
                    if fk_affinity_tier(
                        &source.table_name,
                        &col.col_name,
                        q.child_table,
                        q.slot_col_name,
                    ) != tier
                    {
                        continue;
                    }
                    for cand in q.candidate_keys {
                        if col.family == cand.family() && col.first_pos.contains_key(cand) {
                            best_match =
                                Some((source.source_id, src_rev_idx, col_pos, cand.clone()));
                            break 'outer;
                        }
                    }
                }
            }
        }

        let Some((parent_source_id, src_idx, col_pos, matched_key)) = best_match else {
            return (None, None, None);
        };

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

        let is_child_stream = self.sources[src_idx].is_child_waterfall_stream;
        let parent_sql_snapshot = self.sources[src_idx].origin_sql.clone();
        let parent_col_snapshot = self.sources[src_idx].columns[col_pos].col_name.clone();
        let parent_table_snapshot = self.sources[src_idx].table_name.clone();

        let (seen_count, window, consumed_audit_credit) = {
            let state = self.edges.entry(edge_key).or_insert(EdgeState {
                seen_count: 0,
                next_window: proven_ssthresh_val.unwrap_or(SLOW_START_WINDOWS[0]),
                audit_open_batch_credit: 0,
                structural_key,
                total_consumed_in_loop: 0,
                active_batch_prefetched: 0,
                active_batch_consumed: 0,
                active_batch_closed: true,
                batch_opened_at: Instant::now(),
            });
            state.seen_count += 1;
            if q.is_audit_mode && is_child_stream && state.audit_open_batch_credit > 0 {
                state.audit_open_batch_credit -= 1;
                (state.seen_count, state.next_window, true)
            } else {
                (state.seen_count, state.next_window, false)
            }
        };

        if consumed_audit_credit {
            return (
                None,
                Some((parent_source_id, matched_key)),
                Some(MatchedParentRef {
                    parent_source_id,
                    parent_sql: parent_sql_snapshot,
                    parent_col_name: parent_col_snapshot,
                }),
            );
        }

        // Unproven templates (`ssthresh <= 8`) wait for iteration #2 (`seen_count >= 2`).
        // Proven high-utilization templates (`ssthresh > 8` + `has_template_meta` + not in Audit mode)
        // fast-open on iteration #1 (`seen_count >= 1`) when parent column has > 1 remaining keys!
        let parent_has_multiple = self.sources[src_idx].columns[col_pos].keys.len() > 1;
        let min_seen_to_trigger = if !q.is_audit_mode
            && proven_ssthresh_val.is_some()
            && q.has_template_meta
            && parent_has_multiple
        {
            1
        } else {
            2
        };

        if seen_count < min_seen_to_trigger || !q.has_template_meta {
            if let Some(state) = self.edges.get_mut(&edge_key) {
                state.total_consumed_in_loop += 1;
            }
            return (None, Some((parent_source_id, matched_key)), None);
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
            if q.is_audit_mode && is_child_stream && batch_keys.len() < window {
                state.audit_open_batch_credit = window - batch_keys.len();
            }
            self.active_edge_by_template
                .insert((q.template_hash, q.slot_id), edge_key);
        }

        let plan = BatchPlan {
            parent_source_id,
            parent_sql: parent_sql_snapshot,
            parent_table: parent_table_snapshot,
            parent_col_name: parent_col_snapshot,
            slot_id: q.slot_id,
            family: key_family,
            batch_keys,
        };
        (Some(plan), Some((parent_source_id, matched_key)), None)
    }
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

fn extract_primary_table_name(sql: &str) -> String {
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

fn fk_affinity_tier(
    parent_table: &str,
    parent_col: &str,
    child_table: &str,
    child_col: &str,
) -> u8 {
    let pc = parent_col.to_ascii_lowercase();
    let cc = child_col.to_ascii_lowercase();
    let pt_stem = parent_table.strip_suffix('s').unwrap_or(parent_table);
    let ct_stem = child_table.strip_suffix('s').unwrap_or(child_table);

    if pc == "id" && !pt_stem.is_empty() && cc.ends_with("_id") {
        let fk = format!("{pt_stem}_id");
        let suffix_fk = format!("_{pt_stem}_id");
        if cc == fk || cc.ends_with(&suffix_fk) {
            return 4;
        }
        return 0;
    }

    if cc == "id" && !ct_stem.is_empty() && pc.ends_with("_id") {
        let fk = format!("{ct_stem}_id");
        let suffix_fk = format!("_{ct_stem}_id");
        if pc == fk || pc.ends_with(&suffix_fk) {
            return 4;
        }
        return 0;
    }

    if pc == "id" && cc == "id" && !pt_stem.is_empty() && !ct_stem.is_empty() && pt_stem != ct_stem
    {
        return 0;
    }

    if pc.ends_with("_id") && cc.ends_with("_id") {
        return if pc == cc { 3 } else { 0 };
    }

    if (pc == "id" && cc.ends_with("_id"))
        || (cc == "id" && pc.ends_with("_id"))
        || (pc == cc && pc != "id")
    {
        return 2;
    }

    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use crate::buffer::RESULT_FMT_ALL_TEXT;
    use stride_wire::{FieldDescriptor, OID_INT8};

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
        let (plan1, matched1, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 777,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &k1,
                has_template_meta: false,
                is_audit_mode: false,
            },
            &mut buffer,
        );
        assert!(plan1.is_none());
        assert!(matched1.is_some());

        let k2 = [CompactKey::Int(2)];
        let (plan2, _, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 777,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &k2,
                has_template_meta: true,
                is_audit_mode: false,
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
        let (plan3, _, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 777,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &k10,
                has_template_meta: true,
                is_audit_mode: false,
            },
            &mut buffer,
        );
        let p3 = plan3.expect("stage 1 must trigger window=32");
        assert_eq!(p3.batch_keys.len(), 32);
        assert_eq!(p3.batch_keys[0], CompactKey::Int(10));
        assert_eq!(p3.batch_keys[31], CompactKey::Int(41));
    }

    #[test]
    fn test_fk_affinity_prevents_cross_entity_id_collisions() {
        assert_eq!(fk_affinity_tier("orders", "id", "order_items", "order_id"), 4);
        assert_eq!(fk_affinity_tier("order_items", "product_id", "products", "id"), 4);
        assert_eq!(fk_affinity_tier("orders", "referrer_user_id", "users", "id"), 4);
        assert_eq!(fk_affinity_tier("products", "id", "orders", "user_id"), 0);
        assert_eq!(fk_affinity_tier("order_items", "product_id", "orders", "user_id"), 0);
        assert_eq!(fk_affinity_tier("order_items", "order_id", "shipping_events", "order_id"), 3);
        assert_eq!(fk_affinity_tier("shipping_events", "order_id", "products", "id"), 0);
        assert_eq!(fk_affinity_tier("products", "id", "orders", "id"), 0);
        assert_eq!(fk_affinity_tier("orders", "legacy_ref", "shipments", "order_code"), 1);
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
                is_audit_mode: false,
            },
            &mut buffer,
        );
        for k in [2i64, 10, 42] {
            let key_arr = [CompactKey::Int(k)];
            let (plan_opt, _, _) = detector.evaluate_miss_for_slot(
                &MissedSlotQuery {
                    template_hash: 999,
                    slot_id: 0,
                    child_table: "order_items",
                    slot_col_name: "order_id",
                    non_target_params_hash: 0,
                    result_format_tag: RESULT_FMT_ALL_TEXT,
                    candidate_keys: &key_arr,
                    has_template_meta: true,
                    is_audit_mode: false,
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
        let (plan_eb1, _, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 999,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &ka,
                has_template_meta: true,
                is_audit_mode: false,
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
        let (plan_eb2, _, _) = detector.evaluate_miss_for_slot(
            &MissedSlotQuery {
                template_hash: 999,
                slot_id: 0,
                child_table: "order_items",
                slot_col_name: "order_id",
                non_target_params_hash: 0,
                result_format_tag: RESULT_FMT_ALL_TEXT,
                candidate_keys: &kb,
                has_template_meta: true,
                is_audit_mode: false,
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
