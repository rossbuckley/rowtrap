//! Finds N+1s whose queries are spread over the connections of a pool.
//!
//! `ci-gate` and `audit` only. Every connection publishes the keys its queries returned to one [`PoolIndex`],
//! and lookups that their own connection cannot explain are compared with it. Nothing here changes
//! what is sent to the client or to PostgreSQL.
//!
//! Connections of one database can also belong to unrelated tests or requests that run in parallel,
//! and small ids are the same everywhere. So a match across connections needs more than one on a
//! single connection: the foreign key has to name the parent's table (or the keys are UUIDs), and the
//! lookups have to follow the parent within a short time.

use std::cmp::Ordering as Cmp;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rowtrap_ast::fast_hash64;
use rowtrap_wire::{
    CompactKey, KeyFamily, RowDescription, SelectedColSpec, scan_datarow_selected_columns,
};

use crate::lineage::{
    AFFINITY_LOOSE, AFFINITY_PREFIXED, Contribution, MAX_LINEAGE_ROWS_PER_SOURCE, MIN_DISTINCT_KEYS, ParentLabel,
    SLOW_START_WINDOWS, extract_primary_table_name, fits_better, fk_affinity_tier,
    is_same_column,
};
use crate::origin::Origin;
use crate::telemetry::{ChainChild, ChainId, Telemetry};
use crate::writes::{WriteLog, WriteView};

/// Parent results kept for the whole run, over all databases and users. Results are dropped in the
/// order they arrived: being matched does not protect one, and old results are not removed early.
/// Losing one can hide a chain, lower its count, or credit another recent query on the same table.
pub const MAX_POOL_PARENTS: usize = 256;
/// Estimated size of those results. A single result over this empties the index.
pub const MAX_POOL_BYTES: usize = 16 * 1024 * 1024;
const SHARDS: usize = 16;
/// Bursts tracked per shard. Expired ones go first, then the least recently used. A chain that is
/// already reported stays reported.
const MAX_BURSTS_PER_SHARD: usize = 256;

/// The database a connection uses. Connections only ever see parents of the same scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolScope {
    database: String,
    user: String,
}

impl PoolScope {
    /// From the startup message. PostgreSQL uses the user name if there is no database.
    pub fn from_startup(params: &[(String, String)]) -> Self {
        let get = |name: &str| params.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        let user = get("user").unwrap_or_default();
        Self {
            database: get("database").filter(|d| !d.is_empty()).unwrap_or_else(|| user.clone()),
            user,
        }
    }
}

#[derive(Debug)]
struct SharedColumn {
    name: Arc<str>,
    /// Hash of the table and column names.
    name_hash: u64,
    keys: HashSet<CompactKey>,
    /// Smallest and largest integer key, to rule out most lookups without hashing.
    ints: Option<(i64, i64)>,
}

impl SharedColumn {
    fn holds(&self, key: &CompactKey) -> bool {
        let in_range = match key {
            CompactKey::Int(i) => self.ints.is_some_and(|(min, max)| (min..=max).contains(i)),
            _ => self.ints.is_none(),
        };
        in_range && self.keys.contains(key)
    }
}

/// Name matches a connection remembers.
const MAX_CACHED_TIERS: usize = 4096;

/// The keys one query returned.
#[derive(Debug)]
struct SharedParent {
    scope: Arc<PoolScope>,
    conn_id: u64,
    /// The connection's turn counter, and its value when this result arrived.
    turns: Arc<AtomicU64>,
    turn: u64,
    sql: Arc<str>,
    table: Arc<str>,
    columns: Vec<SharedColumn>,
    bytes: usize,
    published_at: Instant,
    /// Microseconds from `published_at` to the last lookup of any child query that matched.
    last_match_us: AtomicU64,
}

impl SharedParent {
    /// Whether a loop over this result can start or may still be running.
    fn is_recent(&self, now: Instant, window: Duration) -> bool {
        let last = self.published_at + Duration::from_micros(self.last_match_us.load(Ordering::Relaxed));
        now.saturating_duration_since(last) <= window
    }

    fn label(&self, col: usize) -> ParentLabel {
        ParentLabel {
            sql: self.sql.clone(),
            table: self.table.clone(),
            column: self.columns[col].name.clone(),
        }
    }
}

#[derive(Debug, Default)]
struct Ring {
    /// Oldest first, each with its sequence number.
    parents: VecDeque<(u64, Arc<SharedParent>)>,
    next_seq: u64,
    bytes: usize,
}

/// What the lookup's own connection made of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnMatch {
    /// Its own results do not explain it.
    None,
    /// Matched, but its loop has asked for too few different keys to record anything yet.
    Seed,
    /// Recorded as a query that is still needed.
    Batch,
    /// Recorded as a query that batching saves.
    Hit,
    /// Its loop has asked for this key before. That is a repeated query, and never counted.
    Repeat,
}

/// One child query.
#[derive(Clone, Copy)]
pub struct PoolLookup<'a> {
    pub child: ChainChild<'a>,
    pub slot_id: usize,
    pub non_target_params_hash: u64,
}

impl PoolLookup<'_> {
    fn burst_key(&self, parent: &PoolCandidate) -> BurstKey {
        BurstKey {
            child_hash: self.child.hash,
            slot_id: self.slot_id,
            non_target_params_hash: self.non_target_params_hash,
            parent_seq: parent.seq,
            parent_col: parent.col,
        }
    }
}

/// A parent on another connection that could explain a lookup.
#[derive(Debug, Clone)]
pub struct PoolCandidate {
    seq: u64,
    col: usize,
    tier: u8,
    key: CompactKey,
    parent: Arc<SharedParent>,
}

/// A lookup that a burst counts, while PostgreSQL is still working on it.
#[derive(Debug)]
pub struct PendingLookup {
    key: BurstKey,
    burst_id: u64,
    parent: ParentLabel,
    /// Whether the burst was reported when the query was sent.
    published: bool,
    /// Counted here until its connection takes it over: see `Burst::open_seeds`.
    is_seed: bool,
}

/// What [`PoolMember::observe`] did with a lookup.
#[derive(Debug, Default)]
pub struct Observed {
    /// The connection's earlier lookups in this loop are counted here, so it must not count them.
    pub keeps_seeds: bool,
    pub pending: Vec<PendingLookup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BurstKey {
    child_hash: u64,
    slot_id: usize,
    non_target_params_hash: u64,
    parent_seq: u64,
    parent_col: usize,
}

/// Lookups of one child query with the keys of one parent.
#[derive(Debug)]
struct Burst {
    parent: Arc<SharedParent>,
    keys: HashSet<CompactKey>,
    /// Connections of the lookups. Two are enough to know.
    conns: [Option<u64>; 2],
    /// The parent's connection has sent nothing since the parent query.
    parent_conn_held: bool,
    first_at: Instant,
    /// Enough was seen to call it an N+1. This stays true: what follows does not undo it.
    is_chain: bool,
    last_at: Instant,
    /// Distinct keys the current simulated batch still covers, and the size of the next one.
    batch_left: usize,
    next_window: usize,
    amounts: Contribution,
    /// Lookups counted here that their connection takes over with its first report, unless the burst
    /// has been reported by then: the connection, and what each one added.
    open_seeds: Vec<(u64, Contribution)>,
    /// Tells this burst from an expired one with the same key.
    id: u64,
    published: bool,
}

impl Burst {
    fn new(parent: Arc<SharedParent>, id: u64, now: Instant) -> Self {
        Self {
            parent,
            id,
            keys: HashSet::new(),
            conns: [None; 2],
            parent_conn_held: true,
            is_chain: false,
            first_at: now,
            last_at: now,
            batch_left: 0,
            next_window: 0,
            amounts: Contribution::default(),
            open_seeds: Vec::new(),
            published: false,
        }
    }

    /// Adds a lookup and returns what it adds to the chain, on top of what `own` recorded.
    ///
    /// Counts what batching would save the way a single connection does: the first lookup is
    /// needed, and then one for each batch of 8, 32, 128 and 512 keys.
    fn add(&mut self, conn_id: u64, key: &CompactKey, own: OwnMatch, now: Instant) -> Contribution {
        self.last_at = now;
        if !self.conns.contains(&Some(conn_id)) {
            if let Some(free) = self.conns.iter_mut().find(|c| c.is_none()) {
                *free = Some(conn_id);
            }
        }
        self.parent_conn_held &= self.parent.turns.load(Ordering::Relaxed) == self.parent.turn;

        let mut added = Contribution {
            observed: u64::from(matches!(own, OwnMatch::None | OwnMatch::Seed)),
            ..Contribution::default()
        };
        let recorded = matches!(own, OwnMatch::Batch | OwnMatch::Hit);
        if !self.keys.insert(key.clone()) || own == OwnMatch::Repeat {
            // The same key again. Fetching it with others saves nothing, and it is no evidence of a loop.
            added.observed = 0;
        } else if self.keys.len() > 1 && self.batch_left == 0 {
            let window = SLOW_START_WINDOWS[self.next_window];
            self.next_window = (self.next_window + 1).min(SLOW_START_WINDOWS.len() - 1);
            self.batch_left = window - 1;
            if !recorded {
                added.batches = 1;
                added.prefetched = window as u64;
            }
        } else if self.keys.len() > 1 {
            self.batch_left -= 1;
            if own != OwnMatch::Hit {
                added.eliminated = 1;
                added.prefetch_hits = 1;
            }
        }
        if own == OwnMatch::Seed {
            self.open_seeds.push((conn_id, added));
        }
        self.is_chain |= self.spans_connections() && self.keys.len() >= MIN_DISTINCT_KEYS;
        self.amounts += added;
        added
    }

    /// The connection makes its first report, and wants to count its lookups before that as well.
    /// Returns true if they stay here, because they are already part of a reported chain.
    ///
    /// Exactly one side counts them. This is decided under the shard's lock, never by what the other
    /// connections have reported by the time the connection makes its report.
    fn keeps_seeds(&mut self, conn_id: u64) -> bool {
        let mut had_any = false;
        for (_, added) in self.open_seeds.extract_if(.., |(conn, _)| *conn == conn_id) {
            had_any = true;
            if !self.published {
                self.amounts = self.amounts - added;
            }
        }
        had_any && self.published
    }

    /// Lookups that a single connection could not have connected: on two connections or more, or
    /// all on a second one while the first waits. The latter is a Go program that queries inside
    /// `for rows.Next()`.
    fn spans_connections(&self) -> bool {
        match self.conns {
            [Some(_), Some(_)] => true,
            [Some(only), None] => only != self.parent.conn_id && self.parent_conn_held,
            _ => false,
        }
    }
}

/// Parent results and child bursts of all connections of one `ci-gate` or `audit` run.
#[derive(Debug)]
pub struct PoolIndex {
    /// Longest time from the parent, or from the previous lookup, to the next lookup.
    window: Duration,
    next_conn_id: AtomicU64,
    next_burst_id: AtomicU64,
    parents: RwLock<Ring>,
    writes: Arc<WriteLog>,
    /// By child query, so that connections running different queries do not wait for each other.
    bursts: [Mutex<HashMap<BurstKey, Burst>>; SHARDS],
}

impl PoolIndex {
    pub fn new(window: Duration) -> Arc<Self> {
        Arc::new(Self {
            window,
            next_conn_id: AtomicU64::new(1),
            next_burst_id: AtomicU64::new(1),
            parents: RwLock::default(),
            writes: Arc::default(),
            bursts: std::array::from_fn(|_| Mutex::default()),
        })
    }

    pub fn connect(self: &Arc<Self>, scope: PoolScope) -> PoolMember {
        PoolMember {
            index: self.clone(),
            conn_id: self.next_conn_id.fetch_add(1, Ordering::Relaxed),
            turns: Arc::new(AtomicU64::new(0)),
            tiers: HashMap::new(),
            writes: WriteView::new(self.writes.clone(), Arc::from(scope.database.as_str())),
            scope: Arc::new(scope),
        }
    }

    fn insert(&self, parent: SharedParent) {
        let parent = Arc::new(parent);
        let mut evicted = Vec::new();
        if let Ok(mut ring) = self.parents.write() {
            let seq = ring.next_seq;
            ring.next_seq += 1;
            ring.bytes += parent.bytes;
            ring.parents.push_back((seq, parent));
            while ring.parents.len() > MAX_POOL_PARENTS || ring.bytes > MAX_POOL_BYTES {
                let Some((_, old)) = ring.parents.pop_front() else {
                    break;
                };
                ring.bytes -= old.bytes;
                evicted.push(old);
            }
        }
        // Freed after the lock is released.
        drop(evicted);
    }

    fn shard(&self, child_hash: u64) -> &Mutex<HashMap<BurstKey, Burst>> {
        &self.bursts[(child_hash % SHARDS as u64) as usize]
    }
}

/// One connection's access to the [`PoolIndex`].
#[derive(Debug)]
pub struct PoolMember {
    index: Arc<PoolIndex>,
    scope: Arc<PoolScope>,
    conn_id: u64,
    turns: Arc<AtomicU64>,
    /// (parent column, child column) -> how well their names match, and whether they are the same.
    tiers: HashMap<(u64, u64), (u8, bool)>,
    writes: WriteView,
}

impl Drop for PoolMember {
    fn drop(&mut self) {
        self.next_turn();
    }
}

impl PoolMember {
    /// What this run writes to the connection's database, whoever the user is.
    pub(crate) fn written(&self) -> WriteView {
        WriteView::new(self.writes.log.clone(), self.writes.database.clone())
    }

    /// The client sent something new on this connection.
    pub fn next_turn(&self) {
        self.turns.fetch_add(1, Ordering::Relaxed);
    }

    /// Publishes a result. Has to run before the client gets the end of it, or the first lookups
    /// could arrive earlier.
    pub fn publish(&self, sql: &Arc<str>, table: &str, desc: &RowDescription, rows: &[Bytes]) {
        if rows.len() < MIN_DISTINCT_KEYS {
            return;
        }
        let table: Arc<str> = if table.is_empty() {
            Arc::from(extract_primary_table_name(sql))
        } else {
            Arc::from(table)
        };
        let mut columns = Vec::new();
        let mut specs = Vec::new();
        for (col_index, field) in desc.fields.iter().enumerate() {
            if KeyFamily::from_oid(field.type_oid).is_some() {
                specs.push(SelectedColSpec {
                    col_index,
                    lineage_col_pos: columns.len(),
                    type_oid: field.type_oid,
                    format_code: field.format_code,
                });
                columns.push(SharedColumn {
                    name: Arc::from(field.name.as_str()),
                    name_hash: fast_hash64(&format!("{table}.{}", field.name)),
                    keys: HashSet::new(),
                    ints: None,
                });
            }
        }
        for row in rows.iter().take(MAX_LINEAGE_ROWS_PER_SOURCE) {
            let _ = scan_datarow_selected_columns(row, &specs, |pos, key| {
                if let CompactKey::Int(i) = key {
                    let (min, max) = columns[pos].ints.unwrap_or((i, i));
                    columns[pos].ints = Some((min.min(i), max.max(i)));
                }
                columns[pos].keys.insert(key);
            });
        }
        columns.retain(|c| c.keys.len() >= MIN_DISTINCT_KEYS);
        if columns.is_empty() {
            return;
        }
        let key_bytes = |k: &CompactKey| 2 * size_of::<CompactKey>() + k.approx_heap_bytes();
        let bytes = sql.len()
            + columns
                .iter()
                .map(|c| c.keys.iter().map(key_bytes).sum::<usize>())
                .sum::<usize>();
        self.index.insert(SharedParent {
            scope: self.scope.clone(),
            conn_id: self.conn_id,
            turns: self.turns.clone(),
            turn: self.turns.load(Ordering::Relaxed),
            sql: sql.clone(),
            table,
            columns,
            bytes,
            published_at: Instant::now(),
            last_match_us: AtomicU64::new(0),
        });
    }

    /// Recent results that hold the key a lookup asks for and that its foreign key points to.
    ///
    /// If this connection has one itself, only that one counts.
    pub fn candidates(&mut self, lookup: &PoolLookup<'_>, keys: &[CompactKey]) -> Vec<PoolCandidate> {
        let (table, column) = (lookup.child.table, lookup.child.column);
        let now = Instant::now();
        let mut found = Vec::new();
        let child_hash = fast_hash64(&format!("{table}.{column}"));
        let schema_changed_at = self.writes.log.last_schema_change(&self.writes.database);
        let overwrites: Vec<_> = keys.iter().map(|key| self.writes.of_key(key, table, column)).collect();
        if self.tiers.len() >= MAX_CACHED_TIERS {
            self.tiers.clear();
        }
        // Most results in a row come from a few queries.
        let mut last = (0, (0, false));
        let Ok(ring) = self.index.parents.read() else {
            return found;
        };
        for (seq, parent) in ring.parents.iter().rev() {
            if schema_changed_at.is_some_and(|at| parent.published_at <= at) && parent.scope.database == self.scope.database {
                continue;
            }
            let elsewhere = parent.conn_id != self.conn_id;
            // The first column wins, as on a single connection.
            let mut best: Option<PoolCandidate> = None;
            for (col, shared) in parent.columns.iter().enumerate() {
                if last.0 != shared.name_hash {
                    let relation = *self
                        .tiers
                        .entry((shared.name_hash, child_hash))
                        .or_insert_with(|| {
                            (
                                fk_affinity_tier(&parent.table, &shared.name, table, column),
                                is_same_column(&parent.table, &shared.name, table, column),
                            )
                        });
                    last = (shared.name_hash, relation);
                }
                let (tier, same_column) = last.1;
                // Reading listed rows again from another connection is what unrelated requests do,
                // for example to check who is signed in.
                if tier < AFFINITY_LOOSE || (elsewhere && same_column) {
                    continue;
                }
                let name = (&*parent.table, &*shared.name);
                let Some((key, _)) = keys.iter().zip(&overwrites).find(|(key, writes)| {
                    shared.holds(key) && !writes.iter().any(|w| w.hides(key, name, tier, parent.published_at))
                }) else {
                    continue;
                };
                let unique = matches!(key, CompactKey::Uuid(_)) && tier >= AFFINITY_LOOSE;
                if (tier >= AFFINITY_PREFIXED || unique) && best.as_ref().is_none_or(|b| tier > b.tier) {
                    best = Some(PoolCandidate {
                        seq: *seq,
                        col,
                        tier,
                        key: key.clone(),
                        parent: parent.clone(),
                    });
                }
            }
            found.extend(best.filter(|_| {
                (Arc::ptr_eq(&parent.scope, &self.scope) || parent.scope == self.scope)
                    && parent.is_recent(now, self.index.window)
            }));
        }
        drop(ring);
        self.drop_finished(&mut found, lookup, now);
        if found.iter().any(|c| c.parent.conn_id == self.conn_id) {
            found.retain(|c| c.parent.conn_id == self.conn_id);
        }
        found
    }

    /// Drops parents that only other child queries still match: this one has to follow its parent, or
    /// its own previous lookup, within the window.
    fn drop_finished(&self, found: &mut Vec<PoolCandidate>, lookup: &PoolLookup<'_>, now: Instant) {
        let window = self.index.window;
        let just_read = |c: &PoolCandidate| now.saturating_duration_since(c.parent.published_at) <= window;
        if found.iter().all(just_read) {
            return;
        }
        let Ok(bursts) = self.index.shard(lookup.child.hash).lock() else {
            return;
        };
        found.retain(|c| {
            just_read(c)
                || bursts
                    .get(&lookup.burst_key(c))
                    .is_some_and(|b| now.saturating_duration_since(b.last_at) <= window)
        });
    }

    /// Whether any candidate comes from another connection.
    pub fn any_elsewhere(&self, candidates: &[PoolCandidate]) -> bool {
        candidates.iter().any(|c| c.parent.conn_id != self.conn_id)
    }

    /// Whether another connection's result names the lookup's parent table, while the best match on
    /// this connection (`own_tier`) does not.
    pub fn names_parent(&self, candidates: &[PoolCandidate], own_tier: u8) -> bool {
        own_tier < AFFINITY_PREFIXED
            && candidates
                .iter()
                .any(|c| c.parent.conn_id != self.conn_id && c.tier >= AFFINITY_PREFIXED)
    }

    /// Adds a lookup to the bursts of all its possible parents. The best of them gets the chain.
    ///
    /// `is_first_report`: the connection counts this lookup, and wants to count those of the same
    /// loop before it.
    pub fn observe(
        &self,
        lookup: &PoolLookup<'_>,
        candidates: &[PoolCandidate],
        own: OwnMatch,
        is_first_report: bool,
        telemetry: &Telemetry,
    ) -> Observed {
        let mut observed = Observed::default();
        if candidates.is_empty() {
            return observed;
        }
        let now = Instant::now();
        let window = self.index.window;
        let Ok(mut bursts) = self.index.shard(lookup.child.hash).lock() else {
            return observed;
        };
        let new_id = || self.index.next_burst_id.fetch_add(1, Ordering::Relaxed);
        if bursts.len() + candidates.len() > MAX_BURSTS_PER_SHARD {
            bursts.retain(|_, b| now.saturating_duration_since(b.last_at) <= window);
            while bursts.len() + candidates.len() > MAX_BURSTS_PER_SHARD {
                let Some(oldest) = bursts.iter().min_by_key(|(k, b)| (b.last_at, k.parent_seq)).map(|(k, _)| k.clone())
                else {
                    break;
                };
                bursts.remove(&oldest);
            }
        }

        let mut added = Vec::with_capacity(candidates.len());
        for c in candidates {
            let burst_key = lookup.burst_key(c);
            let burst = bursts
                .entry(burst_key.clone())
                .or_insert_with(|| Burst::new(c.parent.clone(), new_id(), now));
            if now.saturating_duration_since(burst.last_at) > window {
                *burst = Burst::new(c.parent.clone(), new_id(), now);
            }
            if is_first_report {
                observed.keeps_seeds |= burst.keeps_seeds(self.conn_id);
            }
            let amounts = burst.add(self.conn_id, &c.key, own, now);
            let since = now.saturating_duration_since(c.parent.published_at).as_micros() as u64;
            c.parent.last_match_us.fetch_max(since, Ordering::Relaxed);
            added.push((burst_key, amounts));
        }

        let best = (1..candidates.len()).fold(0, |best, i| {
            if explains_better(&candidates[i], &bursts[&added[i].0], &candidates[best], &bursts[&added[best].0]) {
                i
            } else {
                best
            }
        });
        for (i, (burst_key, amounts)) in added.iter().enumerate() {
            let Some(burst) = bursts.get_mut(burst_key) else {
                continue;
            };
            let publish = i == best && burst.is_chain;
            let label = || candidates[i].parent.label(candidates[i].col);
            match (burst.published, publish) {
                (false, true) => telemetry.add_pooled(&label(), &lookup.child, &burst.amounts, true),
                (true, true) => telemetry.add_pooled(&label(), &lookup.child, amounts, false),
                (true, false) => {
                    // It was counted without this lookup.
                    let counted = burst.amounts - *amounts;
                    telemetry.remove_pooled(&label(), lookup.child.hash, &counted);
                }
                (false, false) => {}
            }
            let takes_over = publish && !burst.published;
            burst.published = publish;
            if takes_over {
                withdraw_contained(&mut bursts, burst_key, lookup.child.hash, telemetry);
            }
        }
        // What the connection recorded itself, it also times itself.
        if matches!(own, OwnMatch::None | OwnMatch::Seed) {
            for ((key, _), c) in added.into_iter().zip(candidates) {
                if let Some(burst) = bursts.get(&key) {
                    observed.pending.push(PendingLookup {
                        burst_id: burst.id,
                        parent: c.parent.label(c.col),
                        published: burst.published,
                        is_seed: own == OwnMatch::Seed,
                        key,
                    });
                }
            }
        }
        observed
    }

    /// The query of these lookups has finished after `ns`.
    pub fn finish(
        &self,
        pending: &mut Vec<PendingLookup>,
        ns: u64,
        origin: Option<&Arc<Origin>>,
        telemetry: &Telemetry,
    ) {
        for p in pending.drain(..) {
            let Ok(mut bursts) = self.index.shard(p.key.child_hash).lock() else {
                return;
            };
            let published = match bursts.get_mut(&p.key).filter(|b| b.id == p.burst_id) {
                Some(burst) => {
                    burst.amounts.db_ns += ns;
                    if p.is_seed {
                        let mut own = burst.open_seeds.iter_mut().filter(|(conn, _)| *conn == self.conn_id);
                        if let Some(seed) = own.next_back() {
                            seed.1.db_ns = ns;
                        }
                    }
                    burst.published
                }
                // The burst has expired. What it reported stays reported.
                None => p.published,
            };
            if published {
                telemetry.add_chain_time(ChainId::of(&p.parent, p.key.child_hash), ns, origin);
            }
        }
    }
}

/// Takes back chains whose every lookup also belongs to `winner`: their parent holds only some of
/// the keys, so it stopped being a candidate when the loop went past them.
fn withdraw_contained(
    bursts: &mut HashMap<BurstKey, Burst>,
    winner: &BurstKey,
    child_hash: u64,
    telemetry: &Telemetry,
) {
    let Some(best) = bursts.get(winner) else {
        return;
    };
    let contained: Vec<BurstKey> = bursts
        .iter()
        .filter(|(key, b)| {
            b.published
                && *key != winner
                && BurstKey { parent_seq: winner.parent_seq, parent_col: winner.parent_col, ..(*key).clone() } == *winner
                && b.first_at >= best.first_at
                && b.keys.is_subset(&best.keys)
        })
        .map(|(key, _)| key.clone())
        .collect();
    for key in contained {
        if let Some(b) = bursts.get_mut(&key) {
            b.published = false;
            telemetry.remove_pooled(&b.parent.label(key.parent_col), child_hash, &b.amounts);
        }
    }
}

/// Whether parent `a` explains its burst better than the more recent parent `b`.
fn explains_better(a: &PoolCandidate, burst_a: &Burst, b: &PoolCandidate, burst_b: &Burst) -> bool {
    let size = |c: &PoolCandidate| c.parent.columns[c.col].keys.len();
    match a.tier.cmp(&b.tier).then(burst_a.keys.len().cmp(&burst_b.keys.len())) {
        Cmp::Greater => true,
        Cmp::Less => false,
        Cmp::Equal => fits_better(burst_a.keys.len(), size(a), size(b)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::{DetectedChainSummary, ProxyMode};
    use bytes::{BufMut, BytesMut};
    use rowtrap_wire::{FieldDescriptor, OID_INT8};

    const WINDOW: Duration = Duration::from_millis(500);
    /// How long every query takes, in nanoseconds.
    const MS: u64 = 1_000_000;

    struct Run {
        index: Arc<PoolIndex>,
        telemetry: Telemetry,
    }

    impl Run {
        fn new(window: Duration) -> Self {
            Self { index: PoolIndex::new(window), telemetry: Telemetry::redacted(ProxyMode::Audit) }
        }

        fn conn(&self, database: &str, user: &str) -> PoolMember {
            let param = |k: &str, v: &str| (k.to_owned(), v.to_owned());
            self.index.connect(PoolScope::from_startup(&[param("user", user), param("database", database)]))
        }

        fn conns<const N: usize>(&self) -> [PoolMember; N] {
            std::array::from_fn(|_| self.conn("app", "app"))
        }

        /// A child query, sent and matched the way the session does it.
        fn child(&self, conn: &mut PoolMember, table: &str, column: &str, key: i64) {
            conn.next_turn();
            let sql = format!("SELECT 'secret' FROM {table} WHERE {column} = {key}");
            let template = format!("SELECT 'secret' FROM {table} WHERE {column} = __ROWTRAP_KEY__");
            let child = ChainChild {
                hash: rowtrap_ast::fast_hash64(&template),
                template_sql: &template,
                sql: &sql,
                table,
                column,
            };
            let lookup = PoolLookup { child, slot_id: 0, non_target_params_hash: 0 };
            let found = conn.candidates(&lookup, &[CompactKey::Int(key)]);
            let mut observed = conn.observe(&lookup, &found, OwnMatch::None, false, &self.telemetry);
            conn.finish(&mut observed.pending, MS, None, &self.telemetry);
        }

        fn chains(&self) -> Vec<DetectedChainSummary> {
            self.telemetry.snapshot().chains
        }

        fn parents(&self) -> Vec<String> {
            self.chains().into_iter().map(|c| c.parent_table).collect()
        }
    }

    fn parent(conn: &PoolMember, sql: &str, table: &str, ids: impl IntoIterator<Item = i64>) {
        conn.next_turn();
        let desc = RowDescription::from_fields(vec![FieldDescriptor {
            name: "id".to_owned(),
            table_oid: 1,
            col_attr_num: 1,
            type_oid: OID_INT8,
            type_size: 8,
            type_modifier: -1,
            format_code: 0,
        }]);
        let rows: Vec<Bytes> = ids
            .into_iter()
            .map(|id| {
                let mut row = BytesMut::new();
                row.put_i16(1);
                row.put_i32(id.to_string().len() as i32);
                row.put_slice(id.to_string().as_bytes());
                row.freeze()
            })
            .collect();
        conn.publish(&Arc::from(sql), table, &desc, &rows);
    }

    #[test]
    fn a_burst_over_several_connections_is_one_chain() {
        let run = Run::new(WINDOW);
        let [a, mut b, mut c, mut d] = run.conns();
        parent(&a, "SELECT id FROM authors WHERE name = 'secret'", "authors", 1..=50);
        for id in 1..=50 {
            run.child([&mut b, &mut c, &mut d][id as usize % 3], "books", "author_id", id);
        }
        let chains = run.chains();
        assert_eq!(chains.len(), 1);
        let chain = &chains[0];
        // 1 lookup, then batches of 8, 32 and 128: what one connection reports for 50 rows.
        assert_eq!((chain.observed_child_queries, chain.projected_child_queries()), (50, 4));
        assert_eq!((chain.collapsed_batches, chain.parents.len()), (3, 1));
        assert_eq!(chain.db_time_ms, 50.0);
        assert!(!format!("{chain:?}").contains("secret"), "{chain:?}");
    }

    #[test]
    fn three_different_keys_are_needed() {
        let run = Run::new(WINDOW);
        let [a, mut b, mut c] = run.conns();
        parent(&a, "p", "authors", 1..=5);
        for id in [1, 2, 1, 2, 1, 2] {
            run.child(if id == 1 { &mut b } else { &mut c }, "books", "author_id", id);
        }
        assert!(run.chains().is_empty());
        run.child(&mut b, "books", "author_id", 3);
        assert_eq!(run.parents(), ["authors"]);
    }

    #[test]
    fn one_other_connection_counts_only_while_the_parent_waits() {
        for (parent_moves_on, found) in [(false, 1), (true, 0)] {
            let run = Run::new(WINDOW);
            let [a, mut b] = run.conns();
            parent(&a, "p", "authors", 1..=5);
            if parent_moves_on {
                a.next_turn();
            }
            for id in 1..=3 {
                run.child(&mut b, "books", "author_id", id);
            }
            a.next_turn();
            run.child(&mut b, "books", "author_id", 4);
            assert_eq!(run.chains().len(), found, "parent moves on: {parent_moves_on}");
        }
    }

    #[test]
    fn databases_and_users_never_mix() {
        for (database, user) in [("shadow", "app"), ("app", "tenant")] {
            let run = Run::new(WINDOW);
            parent(&run.conn("app", "app"), "p", "authors", 1..=5);
            let mut others = [run.conn(database, user), run.conn(database, user)];
            for id in 1..=5 {
                run.child(&mut others[id as usize % 2], "books", "author_id", id);
            }
            assert!(run.chains().is_empty(), "{database} {user}");
        }
        let scope = PoolScope::from_startup(&[("user".to_owned(), "bob".to_owned())]);
        assert_eq!(scope.database, "bob");
    }

    #[test]
    fn small_ids_need_a_name() {
        let run = Run::new(WINDOW);
        let [a, mut b, mut c] = run.conns();
        parent(&a, "p", "tags", 1..=5);
        for (table, column) in [("books", "author_id"), ("tags", "id"), ("books", "id"), ("books", "number")] {
            for id in 1..=5 {
                run.child(if id % 2 == 0 { &mut b } else { &mut c }, table, column, id);
            }
        }
        assert!(run.chains().is_empty(), "{:?}", run.parents());
    }

    #[test]
    fn the_window_applies_to_every_step() {
        let run = Run::new(Duration::from_millis(40));
        let [a, mut b, mut c] = run.conns();
        parent(&a, "p", "authors", 1..=5);
        for id in 1..=5 {
            std::thread::sleep(Duration::from_millis(60));
            run.child(if id % 2 == 0 { &mut b } else { &mut c }, "books", "author_id", id);
        }
        assert!(run.chains().is_empty());
    }

    #[test]
    fn other_child_queries_do_not_keep_a_parent_alive() {
        let run = Run::new(Duration::from_millis(300));
        let [a, mut b, mut c] = run.conns();
        parent(&a, "p", "authors", 1..=5);
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(80));
            run.child(&mut b, "books", "author_id", 1);
        }
        for id in 1..=5 {
            run.child(if id % 2 == 0 { &mut b } else { &mut c }, "awards", "author_id", id);
        }
        assert!(run.chains().is_empty(), "{:?}", run.parents());
        // The loop that has been running since the parent query is still followed.
        run.child(&mut c, "books", "author_id", 2);
        run.child(&mut b, "books", "author_id", 3);
        assert_eq!(run.parents(), ["authors"]);
    }

    #[test]
    fn a_connection_with_its_own_parent_is_no_evidence_for_others() {
        // Two tests, each with its own list and 2 rows of its own. Together they touch 3 keys.
        let run = Run::new(WINDOW);
        let [a, mut b, mut c] = run.conns();
        parent(&a, "p", "authors", 1..=5);
        for (conn, ids) in [(&mut b, [1, 2]), (&mut c, [2, 3])] {
            parent(conn, "p", "authors", 1..=5);
            for id in ids {
                run.child(conn, "books", "author_id", id);
            }
        }
        assert!(run.chains().is_empty());
    }

    #[test]
    fn a_better_parent_takes_the_whole_burst() {
        // Both queries hold the first keys. Only the older one holds all of them.
        let run = Run::new(WINDOW);
        let [a, b, mut c, mut d] = run.conns();
        parent(&a, "SELECT id FROM authors", "authors", 1..=9);
        parent(&b, "SELECT id FROM authors WHERE active", "authors", 1..=4);
        for id in 1..=9 {
            run.child(if id % 2 == 0 { &mut c } else { &mut d }, "books", "author_id", id);
            assert!(run.chains().len() <= 1, "{:?}", run.chains());
        }
        let chains = run.chains();
        assert_eq!(chains[0].parent_sql, "SELECT id FROM authors");
        assert_eq!(chains[0].observed_child_queries, 9);
        assert_eq!(chains[0].parents.len(), 1);
    }

    #[test]
    fn memory_is_bounded() {
        let run = Run::new(WINDOW);
        let [a, mut b] = run.conns();
        for i in 0..1_000 {
            parent(&a, "p", "authors", i..i + 60);
            run.child(&mut b, "books", "author_id", i);
            run.child(&mut b, &format!("t{i}"), "author_id", i);
        }
        let ring = run.index.parents.read().unwrap();
        assert!(ring.parents.len() <= MAX_POOL_PARENTS && ring.bytes <= MAX_POOL_BYTES);
        assert_eq!(ring.bytes, ring.parents.iter().map(|(_, p)| p.bytes).sum::<usize>());
        for shard in &run.index.bursts {
            assert!(shard.lock().unwrap().len() <= MAX_BURSTS_PER_SHARD);
        }
        drop(ring);
        // One result over the limit is not kept, and leaves the index usable.
        let huge: Arc<str> = Arc::from("x".repeat(MAX_POOL_BYTES + 1));
        parent(&a, &huge, "authors", 1..=5);
        assert_eq!(run.index.parents.read().unwrap().parents.len(), 0);
    }

    #[test]
    fn the_oldest_parent_goes_first_even_while_it_is_matched() {
        let found_after = |others: usize| {
            let run = Run::new(WINDOW);
            let [a, mut b, mut c] = run.conns();
            let other_database = run.conn("other", "app");
            parent(&a, "p", "authors", 1..=6);
            run.child(&mut b, "books", "author_id", 1);
            run.child(&mut c, "books", "author_id", 2);
            for _ in 0..others {
                parent(&other_database, "q", "tags", 1..=3);
            }
            for id in 3..=6 {
                run.child(if id % 2 == 0 { &mut c } else { &mut b }, "books", "author_id", id);
            }
            run.parents()
        };
        assert_eq!(found_after(MAX_POOL_PARENTS - 1), ["authors"]);
        assert!(found_after(MAX_POOL_PARENTS).is_empty());
    }

    #[test]
    fn parallel_connections_find_the_same_chains() {
        for _ in 0..20 {
            let run = Run::new(WINDOW);
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        let [a, mut b, mut c] = run.conns();
                        parent(&a, "p", "authors", 1..=30);
                        for id in 1..=30 {
                            run.child(if id % 2 == 0 { &mut b } else { &mut c }, "books", "author_id", id);
                        }
                    });
                }
            });
            let chains = run.chains();
            assert_eq!(chains.len(), 1);
            assert!(chains[0].queries_eliminated < chains[0].observed_child_queries);
        }
    }

    /// The parent's connection helps with the child queries. It counts them itself from the third
    /// one on. The two before that are counted by either side, whatever the others do in between.
    #[test]
    fn a_lookup_is_counted_once_however_connections_interleave() {
        let (sql, template) = ("SELECT id FROM authors", "SELECT 'secret' FROM books WHERE author_id = __ROWTRAP_KEY__");
        let child = ChainChild {
            hash: rowtrap_ast::fast_hash64(template),
            template_sql: template,
            sql: template,
            table: "books",
            column: "author_id",
        };
        let lookup = PoolLookup { child, slot_id: 0, non_target_params_hash: 0 };
        let label = ParentLabel { sql: Arc::from(sql), table: Arc::from("authors"), column: Arc::from("id") };
        // Other connections run this many of the 17 other lookups before each of the three here, and
        // between the pool's half and the connection's half of the third.
        for gaps in (0..256).map(|i| [i % 4, i / 4 % 4, i / 16 % 4, i / 64]) {
            for seeds_finish_late in [false, true] {
                let run = Run::new(WINDOW);
                let [mut a, mut b, mut c] = run.conns();
                parent(&a, sql, "authors", 1..=20);
                let mut keys = 4..=20;
                let mut others = |n: usize| {
                    for key in keys.by_ref().take(n) {
                        run.child(if key % 2 == 0 { &mut b } else { &mut c }, "books", "author_id", key);
                    }
                };
                let mut own = Contribution::default();
                for key in [1, 2] {
                    others(gaps[key as usize - 1]);
                    a.next_turn();
                    let found = a.candidates(&lookup, &[CompactKey::Int(key)]);
                    let mut seed = a.observe(&lookup, &found, OwnMatch::Seed, false, &run.telemetry);
                    if seeds_finish_late {
                        others(1);
                    }
                    a.finish(&mut seed.pending, MS, None, &run.telemetry);
                    own.observed += 1;
                    own.db_ns += MS;
                }
                others(gaps[2]);
                a.next_turn();
                let found = a.candidates(&lookup, &[CompactKey::Int(3)]);
                let third = a.observe(&lookup, &found, OwnMatch::Hit, true, &run.telemetry);
                assert!(third.pending.is_empty());
                others(gaps[3]);
                let last = Contribution { observed: 1, eliminated: 1, prefetch_hits: 1, ..Contribution::default() };
                if third.keeps_seeds {
                    own = last;
                } else {
                    own += last;
                }
                run.telemetry.add_chain(&label, &child, &own);
                run.telemetry.add_chain_time(ChainId::new(sql, "id", child.hash), MS, None);
                others(17);
                let chains = run.chains();
                let got = (chains.len(), chains[0].observed_child_queries, chains[0].db_time_ms);
                assert_eq!(got, (1, 20, 20.0), "{gaps:?} {seeds_finish_late}");
            }
        }
    }

    #[test]
    fn a_repeated_key_is_never_counted() {
        let run = Run::new(WINDOW);
        let [a, mut b, mut c] = run.conns();
        parent(&a, "p", "authors", 1..=5);
        for id in [1, 2, 3, 3, 1, 3, 2, 3, 4] {
            run.child(if id % 2 == 0 { &mut b } else { &mut c }, "books", "author_id", id);
        }
        let chain = &run.chains()[0];
        assert_eq!((chain.observed_child_queries, chain.projected_child_queries()), (4, 2));
    }

    fn written(run: &Run, database: &str, sql: &str, ids: &[&str], sent_at: Instant) {
        let desc = RowDescription::from_fields(vec![FieldDescriptor {
            name: "id".to_owned(),
            table_oid: 1,
            col_attr_num: 1,
            type_oid: OID_INT8,
            type_size: 8,
            type_modifier: -1,
            format_code: 0,
        }]);
        let rows: Vec<Bytes> = ids
            .iter()
            .map(|id| {
                let mut row = BytesMut::new();
                row.put_i16(1);
                row.put_i32(id.len() as i32);
                row.put_slice(id.as_bytes());
                row.freeze()
            })
            .collect();
        let target = crate::writes::WriteTarget::of(sql).expect("a write");
        run.index.writes.record(&Arc::from(database), &target, &desc, &rows, sent_at);
    }

    #[test]
    fn keys_the_run_inserted_do_not_come_from_an_older_result() {
        let insert = "INSERT INTO shop_authors (n) VALUES (1) RETURNING id";
        // (listed table, database, statement, whether it is sent after the list was read, chains)
        for (listed, database, sql, after, chains) in [
            ("library_authors", "app", insert, true, 0),
            ("library_authors", "app", insert, false, 1),
            ("library_authors", "other", insert, true, 1),
            // `author_id` names this table in full.
            ("authors", "app", insert, true, 1),
            ("library_authors", "app", "INSERT INTO tags (n) VALUES (1) RETURNING id", true, 1),
            // The loop updates the rows it has listed.
            ("authors", "app", "UPDATE authors SET n = 1 RETURNING id", true, 1),
        ] {
            let run = Run::new(WINDOW);
            let [a, mut b, mut c] = run.conns();
            let before = Instant::now();
            parent(&a, "p", listed, 1..=5);
            written(&run, database, sql, &["1", "2", "3", "4", "5"], if after { Instant::now() } else { before });
            for id in 1..=5 {
                run.child(if id % 2 == 0 { &mut b } else { &mut c }, "books", "author_id", id);
            }
            assert_eq!(run.chains().len(), chains, "{listed} {database} {sql} {after}");
        }
    }

    #[test]
    fn a_schema_change_on_any_connection_ends_older_results() {
        for (database, chains) in [("app", 0), ("other", 1)] {
            let run = Run::new(WINDOW);
            let [a, mut b, mut c] = run.conns();
            parent(&a, "p", "authors", 1..=5);
            run.index.writes.schema_changed(&Arc::from(database), Instant::now());
            for id in 1..=5 {
                run.child(if id % 2 == 0 { &mut b } else { &mut c }, "books", "author_id", id);
            }
            assert_eq!(run.chains().len(), chains, "{database}");
        }
    }
}
