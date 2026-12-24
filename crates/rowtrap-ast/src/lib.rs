use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock, RwLock};

use bytes::Bytes;
use sqlparser::ast::{
    BinaryOperator, Expr, Ident, JoinConstraint, JoinOperator, Query, SetExpr, Statement,
    TableFactor, UnaryOperator, Value, Visit, VisitMut, Visitor, VisitorMut,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use rowtrap_wire::{
    CanonicalKey, CompactKey, KeyFamily, decode_text_for_family, normalize_uuid_str,
    parse_i64_ascii, parse_uuid_str_to_bytes,
};

pub const GLOBAL_AST_CACHE_CAPACITY: usize = 4096;
const AST_CACHE_SHARDS: usize = 16;
const SHARD_CAPACITY: usize = GLOBAL_AST_CACHE_CAPACITY / AST_CACHE_SHARDS;

const VOLATILE_FUNCTION_DENYLIST: &[&str] = &[
    "random",
    "random_normal",
    "setseed",
    "nextval",
    "currval",
    "setval",
    "lastval",
    "clock_timestamp",
    "statement_timestamp",
    "timeofday",
    "txid_current",
    "txid_current_if_assigned",
    "pg_current_xact_id",
    "pg_current_xact_id_if_assigned",
    "gen_random_uuid",
    "uuid_generate_v1",
    "uuid_generate_v1mc",
    "uuid_generate_v4",
    "pg_sleep",
    "pg_sleep_for",
    "pg_sleep_until",
    "pg_advisory_lock",
    "pg_advisory_lock_shared",
    "pg_try_advisory_lock",
    "pg_try_advisory_lock_shared",
    "pg_advisory_xact_lock",
    "pg_advisory_xact_lock_shared",
    "pg_try_advisory_xact_lock",
    "pg_try_advisory_xact_lock_shared",
    "pg_advisory_unlock",
    "pg_advisory_unlock_all",
    "pg_notify",
    "dblink",
    "dblink_exec",
    "lo_creat",
    "lo_create",
    "lo_unlink",
    "lo_import",
    "lo_export",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_stat_reset",
    "set_config",
    "current_setting",
    "session_user",
    "current_user",
    "current_role",
    "current_schema",
    "current_schemas",
];

const SESSION_NILADIC_KEYWORDS: &[&str] = &[
    "session_user",
    "current_user",
    "current_role",
    "current_schema",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanHygieneAction {
    None,
    /// `DISCARD ALL`, `DISCARD PLANS`, `DISCARD TEMP`, `DEALLOCATE ALL`, or DDL (`ALTER`/`DROP`/`CREATE`)
    ResetAllPlans,
    /// `DEALLOCATE [PREPARE] <specific_name>`
    DeallocateOne(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailClosedReason {
    EmptyOrMultiStatement,
    ParseError,
    NonSelectStatement,
    WritableOrMutatingAst,
    LockingClause,
    SelectInto,
    NonSimpleSelectBody,
    UnsupportedOuterJoin,
    VolatileFunction(String),
    NoEligibleEqualityPredicate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementAnalysis {
    /// Pure single-SELECT query with >= 1 top-level equality key candidate slot.
    Eligible(AnalyzedSelect),
    /// Pure read-only SELECT (e.g. parent `SELECT * FROM orders LIMIT 50` with no `WHERE col = k`),
    /// safe NOT to invalidate the micro-buffer and eligible to feed the Lineage Ring.
    PureReadNoSlot {
        reason: FailClosedReason,
        primary_table: Arc<str>,
    },
    /// Pure or mutating query rejected by the Purity Gate, forwarded untouched without batching.
    FailClosed {
        reason: FailClosedReason,
        invalidate_buffer: bool,
        mutates_session_state: bool,
        plan_hygiene: PlanHygieneAction,
    },
}

impl StatementAnalysis {
    #[inline]
    pub fn primary_table(&self) -> &str {
        match self {
            Self::Eligible(a) => &a.primary_table,
            Self::PureReadNoSlot { primary_table, .. } => primary_table,
            Self::FailClosed { .. } => "",
        }
    }

    #[inline]
    pub fn mutates_session_state(&self) -> bool {
        match self {
            Self::FailClosed {
                mutates_session_state,
                ..
            } => *mutates_session_state,
            _ => false,
        }
    }

    #[inline]
    pub fn plan_hygiene(&self) -> &PlanHygieneAction {
        match self {
            Self::FailClosed { plan_hygiene, .. } => plan_hygiene,
            _ => &PlanHygieneAction::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathStep {
    Nested,
    AndLeft,
    AndRight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EqSide {
    LeftIsValue,
    RightIsValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotBinding {
    /// `$index` (1-based PostgreSQL parameter placeholder `$1`, `$2`, ...)
    Placeholder { param_index: usize },
    /// Literal value directly embedded in a Simple Query (`WHERE id = 42` or `WHERE sku = 'A'`)
    Literal(LiteralKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiteralKey {
    Int {
        raw: String,
        compact: CompactKey,
    },
    Str {
        raw: String,
        compact_candidates: Vec<CompactKey>,
    },
}

impl LiteralKey {
    pub fn from_int(val: i64) -> Self {
        Self::Int {
            raw: val.to_string(),
            compact: CompactKey::Int(val),
        }
    }

    pub fn from_str(s: String) -> Self {
        let mut cands = Vec::with_capacity(2);
        if let Some(u) = parse_uuid_str_to_bytes(&s) {
            cands.push(CompactKey::Uuid(u));
        }
        cands.push(CompactKey::Text(Bytes::copy_from_slice(s.as_bytes())));
        Self::Str {
            raw: s,
            compact_candidates: cands,
        }
    }

    #[inline]
    pub fn compact_candidates(&self) -> &[CompactKey] {
        match self {
            Self::Int { compact, .. } => std::slice::from_ref(compact),
            Self::Str {
                compact_candidates, ..
            } => compact_candidates.as_slice(),
        }
    }

    pub fn candidate_keys(&self) -> Vec<CanonicalKey> {
        match self {
            Self::Int { raw, .. } => vec![CanonicalKey {
                family: KeyFamily::Int,
                canonical: raw.clone(),
            }],
            Self::Str { raw, .. } => {
                let mut out = Vec::with_capacity(2);
                if let Some(u) = normalize_uuid_str(raw) {
                    out.push(CanonicalKey {
                        family: KeyFamily::Uuid,
                        canonical: u,
                    });
                }
                if let Some(t) = decode_text_for_family(KeyFamily::Text, raw) {
                    out.push(t);
                }
                out
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct CandidateSlot {
    pub slot_id: usize,
    pub column_name: Arc<str>,
    pub table_qualifier: Option<Arc<str>>,
    pub binding: SlotBinding,
    /// Normalized SQL template string with ONLY this target slot replaced by `__ROWTRAP_KEY__`.
    pub template_sql: Arc<str>,
    /// Fast 64-bit deterministic hash of `template_sql`.
    pub template_hash: u64,
    /// Lazily-computed parameterized `CROSS JOIN LATERAL` SQL for `[Int, Uuid, Text]`.
    lazy_lateral_sql: [Arc<OnceLock<Option<Arc<str>>>>; 3],
    /// Pre-computed backend prepared statement identifier `__rowtrap_b_<id>` for `[Int, Uuid, Text]`.
    precomputed_batch_stmt_names: [Arc<str>; 3],
    base_query: Arc<Query>,
    path: Vec<PathStep>,
    side: EqSide,
    inside_cast: bool,
}

impl PartialEq for CandidateSlot {
    fn eq(&self, other: &Self) -> bool {
        self.slot_id == other.slot_id
            && self.column_name == other.column_name
            && self.table_qualifier == other.table_qualifier
            && self.binding == other.binding
            && self.template_hash == other.template_hash
    }
}
impl Eq for CandidateSlot {}

impl CandidateSlot {
    #[inline]
    pub fn lateral_sql(&self, family: KeyFamily) -> Option<&Arc<str>> {
        self.lazy_lateral_sql[family.index()]
            .get_or_init(|| {
                build_parameterized_lateral(
                    &self.base_query,
                    &self.path,
                    self.side,
                    self.inside_cast,
                    &self.binding,
                    family,
                )
                .map(Arc::from)
            })
            .as_ref()
    }

    #[inline]
    pub fn batch_stmt_name(&self, family: KeyFamily) -> &Arc<str> {
        &self.precomputed_batch_stmt_names[family.index()]
    }

    /// Builds the `CROSS JOIN LATERAL` batch SQL with the top-level `LIMIT $limit_param_index`
    /// replaced by the validated integer literal `limit_value` (`1..=MAX_INLINE_LIMIT`).
    ///
    /// Remaining placeholders are renumbered densely after `$1` (the key array), in their original
    /// order, so the batch Bind carries `[key_array, other params minus the LIMIT param...]`.
    /// This sidesteps PostgreSQL's generic-plan choice (execution #6+ of a prepared statement)
    /// being made without knowledge of the bound `LIMIT` value.
    pub fn lateral_sql_with_inline_limit(
        &self,
        family: KeyFamily,
        limit_param_index: usize,
        limit_value: i64,
    ) -> Option<String> {
        if !(1..=MAX_INLINE_LIMIT).contains(&limit_value) {
            return None;
        }
        let mut cloned = (*self.base_query).clone();
        if cloned
            .limit
            .as_ref()
            .and_then(bare_limit_placeholder)
            != Some(limit_param_index)
        {
            return None;
        }
        let lateral_ref = Expr::CompoundIdentifier(vec![
            Ident::new("__rowtrap_k"),
            Ident::new("__rowtrap_val"),
        ]);
        if !replace_slot_in_query(&mut cloned, &self.path, self.side, self.inside_cast, lateral_ref) {
            return None;
        }
        cloned.limit = Some(Expr::Value(Value::Number(limit_value.to_string(), false)));

        let mut removed = Vec::with_capacity(2);
        if let SlotBinding::Placeholder { param_index } = self.binding {
            if param_index == limit_param_index {
                return None;
            }
            removed.push(param_index);
        }
        removed.push(limit_param_index);
        let mut renumber = PlaceholderRenumber {
            removed,
            failed: false,
        };
        let _ = VisitMut::visit(&mut cloned, &mut renumber);
        if renumber.failed {
            return None;
        }
        Some(wrap_lateral(&cloned.to_string(), family))
    }

    /// Backend statement name for a `LIMIT`-specialized batch statement.
    pub fn limit_specialized_stmt_name(&self, family: KeyFamily, limit_value: i64) -> Arc<str> {
        Arc::from(format!(
            "{}_l{limit_value}",
            self.precomputed_batch_stmt_names[family.index()]
        ))
    }
}

fn wrap_lateral(inner_sql: &str, family: KeyFamily) -> String {
    let sql_type = family.batch_sql_type();
    format!(
        "SELECT __rowtrap_k.__rowtrap_idx, __rowtrap_sub.* \
         FROM unnest($1::{sql_type}[]) WITH ORDINALITY AS __rowtrap_k(__rowtrap_val, __rowtrap_idx) \
         CROSS JOIN LATERAL ({inner_sql}) AS __rowtrap_sub \
         ORDER BY __rowtrap_k.__rowtrap_idx"
    )
}

/// Renumbers `$i` placeholders after removing the parameters in `removed`:
/// `$i -> $(1 + i - |{r in removed : r < i}|)`, reserving `$1` for the batch key array.
struct PlaceholderRenumber {
    removed: Vec<usize>,
    failed: bool,
}

impl VisitorMut for PlaceholderRenumber {
    type Break = ();

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        if let Expr::Value(Value::Placeholder(p)) = expr {
            let Some(idx) = parse_pg_placeholder(p) else {
                self.failed = true;
                return ControlFlow::Break(());
            };
            if self.removed.contains(&idx) {
                self.failed = true;
                return ControlFlow::Break(());
            }
            let below = self.removed.iter().filter(|&&r| r < idx).count();
            *p = format!("${}", 1 + idx - below);
        }
        ControlFlow::Continue(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedSelect {
    pub original_sql: Arc<str>,
    pub sql_hash: u64,
    pub primary_table: Arc<str>,
    query: Box<Query>,
    pub slots: Vec<CandidateSlot>,
    pub max_param_index: usize,
    /// 1-based index of a bare top-level `LIMIT $N` / `LIMIT $N::<int type>` placeholder that occurs
    /// exactly once in the statement (e.g. SQLAlchemy's `LIMIT %(param_1)s::INTEGER`). Enables the
    /// engine to specialize backend batch statements with an inlined, validated `LIMIT <n>` literal.
    pub limit_param_index: Option<usize>,
}

struct AstCacheShard {
    entries: HashMap<u64, (Arc<str>, Arc<StatementAnalysis>)>,
}

fn global_ast_shards() -> &'static [RwLock<AstCacheShard>; AST_CACHE_SHARDS] {
    static GLOBAL_CACHE: OnceLock<[RwLock<AstCacheShard>; AST_CACHE_SHARDS]> = OnceLock::new();
    GLOBAL_CACHE.get_or_init(|| {
        std::array::from_fn(|_| {
            RwLock::new(AstCacheShard {
                entries: HashMap::with_capacity(SHARD_CAPACITY),
            })
        })
    })
}

/// What an analysis is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    /// The query may be rewritten, or answered from rows that were fetched earlier.
    Rewrite,
    /// Queries are only counted. `SELECT ... FOR UPDATE` and `SELECT random(), ...` must never be
    /// rewritten, but a loop of them is an N+1 like any other.
    Watch,
}

impl Usage {
    /// Keeps the two apart in the shared cache.
    fn cache_key(self, hash: u64) -> u64 {
        match self {
            Self::Rewrite => hash,
            Self::Watch => !hash,
        }
    }
}

/// Rows that were fetched earlier are stale after any of these, but a loop that saves something for
/// every row, or runs each step in a transaction of its own, is still one loop. A `ROLLBACK` does end
/// it: it is what separates two tests.
fn continues_a_loop(statement: &Statement) -> bool {
    matches!(
        statement,
        Statement::Insert(_)
            | Statement::Update { .. }
            | Statement::Delete(_)
            | Statement::StartTransaction { .. }
            | Statement::Commit { .. }
            | Statement::Savepoint { .. }
            | Statement::ReleaseSavepoint { .. }
    )
}

/// Process-global sharded memoized AST cache (4,096 templates across 16 RwLock shards)
/// ensuring `sqlparser` runs at most once per distinct SQL template across the proxy's lifetime.
pub fn analyze_sql_cached(sql: &str, usage: Usage) -> Arc<StatementAnalysis> {
    let shards = global_ast_shards();

    let trimmed = sql.trim();
    let h = usage.cache_key(fast_hash64(trimmed));
    let shard = &shards[(h as usize) & (AST_CACHE_SHARDS - 1)];

    if let Ok(guard) = shard.read() {
        if let Some((cached_sql, cached_analysis)) = guard.entries.get(&h) {
            if cached_sql.as_ref() == trimmed {
                return cached_analysis.clone();
            }
        }
    }

    let computed = Arc::new(analyze_sql_for(trimmed, usage));
    if trimmed.len() <= 8192 {
        if let Ok(mut guard) = shard.write() {
            if guard.entries.len() >= SHARD_CAPACITY && !guard.entries.contains_key(&h) {
                guard.entries.clear();
            }
            guard
                .entries
                .insert(h, (Arc::from(trimmed), computed.clone()));
        }
    }
    computed
}

/// Zero-allocation normalized template lookup for Simple Queries with a single `col = <int_literal>`
/// predicate (e.g., `SELECT ... FROM products WHERE id = 1042`). Shares the exact `$1` cache entry
/// in `GLOBAL_CACHE`, so `sqlparser` runs ONCE per Simple Query template across all distinct integer keys!
pub fn try_lookup_simple_eq_int_cached(sql: &str, usage: Usage) -> Option<(Arc<StatementAnalysis>, i64)> {
    let trimmed = sql.trim();
    let (lit_start, lit_end, int_val) = scan_single_eq_int_literal(trimmed)?;
    let prefix = &trimmed[..lit_start];
    let suffix = &trimmed[lit_end..];
    let norm_h = usage.cache_key(fast_hash64_3(prefix, "$1", suffix));

    let shards = global_ast_shards();
    let shard = &shards[(norm_h as usize) & (AST_CACHE_SHARDS - 1)];

    if let Ok(guard) = shard.read() {
        if let Some((cached_sql, cached_analysis)) = guard.entries.get(&norm_h) {
            let cs = cached_sql.as_ref();
            if cs.len() == prefix.len() + 2 + suffix.len()
                && cs.starts_with(prefix)
                && cs[prefix.len()..].starts_with("$1")
                && cs.ends_with(suffix)
            {
                return Some((cached_analysis.clone(), int_val));
            }
        }
    }

    let mut norm_sql = String::with_capacity(prefix.len() + 2 + suffix.len());
    norm_sql.push_str(prefix);
    norm_sql.push_str("$1");
    norm_sql.push_str(suffix);

    let computed = Arc::new(analyze_sql_for(&norm_sql, usage));
    if norm_sql.len() <= 8192 {
        if let Ok(mut guard) = shard.write() {
            if guard.entries.len() >= SHARD_CAPACITY && !guard.entries.contains_key(&norm_h) {
                guard.entries.clear();
            }
            guard
                .entries
                .insert(norm_h, (Arc::from(norm_sql), computed.clone()));
        }
    }
    Some((computed, int_val))
}

#[inline]
fn scan_single_eq_int_literal(trimmed: &str) -> Option<(usize, usize, i64)> {
    let bytes = trimmed.as_bytes();
    if bytes.len() < 14 || !bytes[..6].eq_ignore_ascii_case(b"select") || !bytes[6].is_ascii_whitespace() {
        return None;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'$' | b'\'' | b'"' | b'\\' | b'-' | b'/' => return None,
            b';' if idx + 1 != bytes.len() => return None,
            _ => {}
        }
    }
    let mut found: Option<(usize, usize, i64)> = None;
    let mut i = 7usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let prev = bytes[i - 1];
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if matches!(prev, b'!' | b'<' | b'>' | b'=' | b':') || matches!(next, b'=' | b'>') {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_digit() {
                let lit_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                let lit_end = j;
                if lit_end - lit_start > 19 {
                    return None;
                }
                let boundary_ok = lit_end == bytes.len()
                    || bytes[lit_end].is_ascii_whitespace()
                    || bytes[lit_end] == b')'
                    || (bytes[lit_end] == b';' && lit_end + 1 == bytes.len());
                if !boundary_ok {
                    return None;
                }
                if found.is_some() {
                    return None; // Multiple `= <int>` predicates -> fall back to full AST
                }
                let val = parse_i64_ascii(&bytes[lit_start..lit_end])?;
                found = Some((lit_start, lit_end, val));
                i = lit_end;
                continue;
            }
        }
        i += 1;
    }
    found
}

#[inline]
fn fast_hash64_3(a: &str, b: &str, c: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in [a.as_bytes(), b.as_bytes(), c.as_bytes()] {
        for &byte in part {
            h ^= u64::from(byte);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

/// Analyzes an arbitrary SQL string through Rowtrap's Fail-Closed AST Purity Gate.
pub fn analyze_sql(sql: &str) -> StatementAnalysis {
    analyze_sql_for(sql, Usage::Rewrite)
}

pub fn analyze_sql_for(sql: &str, usage: Usage) -> StatementAnalysis {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::EmptyOrMultiStatement,
            invalidate_buffer: false,
            mutates_session_state: false,
            plan_hygiene: PlanHygieneAction::None,
        };
    }

    let (raw_mutates_session, plan_hygiene) = classify_sql_control_effects(trimmed);

    let dialect = PostgreSqlDialect {};
    let parsed = Parser::parse_sql(&dialect, trimmed);
    // The parser doesn't know the two weaker row locks.
    let parsed = match parsed {
        Err(_) if usage == Usage::Watch && trimmed.contains(" KEY ") => Parser::parse_sql(
            &dialect,
            &trimmed.replace(" FOR NO KEY UPDATE", " FOR UPDATE").replace(" FOR KEY SHARE", " FOR SHARE"),
        ),
        parsed => parsed,
    };
    let mut statements = match parsed {
        Ok(stmts) => stmts,
        Err(_) => {
            return StatementAnalysis::FailClosed {
                reason: FailClosedReason::ParseError,
                invalidate_buffer: true,
                mutates_session_state: raw_mutates_session,
                plan_hygiene,
            };
        }
    };

    if statements.len() != 1 {
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::EmptyOrMultiStatement,
            invalidate_buffer: true,
            mutates_session_state: raw_mutates_session,
            plan_hygiene,
        };
    }

    let stmt = statements.pop().expect("checked len == 1");
    let Statement::Query(query) = stmt else {
        let ast_mutates_session = raw_mutates_session
            || matches!(
                stmt,
                Statement::SetVariable { .. }
                    | Statement::SetTimeZone { .. }
                    | Statement::SetNames { .. }
                    | Statement::SetNamesDefault {}
                    | Statement::Discard { .. }
            );
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::NonSelectStatement,
            invalidate_buffer: usage == Usage::Rewrite || !continues_a_loop(&stmt),
            mutates_session_state: ast_mutates_session,
            plan_hygiene,
        };
    };

    // Walk entire Query AST (including CTEs, subqueries, expressions, locks).
    let mut visitor = PurityVisitor {
        may_lock: usage == Usage::Watch,
        ..PurityVisitor::default()
    };
    let _ = query.visit(&mut visitor);
    let mutates_session = raw_mutates_session || visitor.mutates_session_state;

    if visitor.has_mutation {
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::WritableOrMutatingAst,
            invalidate_buffer: true,
            mutates_session_state: mutates_session,
            plan_hygiene: PlanHygieneAction::None,
        };
    }
    if visitor.has_into {
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::SelectInto,
            invalidate_buffer: true,
            mutates_session_state: mutates_session,
            plan_hygiene: PlanHygieneAction::None,
        };
    }
    if visitor.has_lock {
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::LockingClause,
            invalidate_buffer: true,
            mutates_session_state: mutates_session,
            plan_hygiene: PlanHygieneAction::None,
        };
    }
    if let Some(fn_name) = visitor.volatile_fn.filter(|_| usage == Usage::Rewrite) {
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::VolatileFunction(fn_name),
            invalidate_buffer: true,
            mutates_session_state: mutates_session,
            plan_hygiene: PlanHygieneAction::None,
        };
    }
    if mutates_session {
        return StatementAnalysis::FailClosed {
            reason: FailClosedReason::VolatileFunction("set_config".to_owned()),
            invalidate_buffer: true,
            mutates_session_state: true,
            plan_hygiene: PlanHygieneAction::None,
        };
    }

    // Must be a simple top-level SELECT (not UNION / INTERSECT / EXCEPT / VALUES).
    let SetExpr::Select(select) = query.body.as_ref() else {
        return StatementAnalysis::PureReadNoSlot {
            reason: FailClosedReason::NonSimpleSelectBody,
            primary_table: Arc::from(""),
        };
    };

    if select.from.is_empty() {
        return StatementAnalysis::PureReadNoSlot {
            reason: FailClosedReason::NoEligibleEqualityPredicate,
            primary_table: Arc::from(""),
        };
    }

    let primary_table: Arc<str> = select
        .from
        .first()
        .and_then(|twj| primary_table_of_factor(&twj.relation))
        .map(Arc::from)
        .unwrap_or_else(|| Arc::from(""));

    // Determine tables/aliases guaranteed to be non-nullable driving relations in FROM.
    let mut allowed_qualifiers: HashSet<String> = HashSet::new();
    let mut single_relation_no_joins = select.from.len() == 1 && select.from[0].joins.is_empty();
    for twj in &select.from {
        if let Some(names) = relation_names(&twj.relation) {
            for n in names {
                allowed_qualifiers.insert(n);
            }
        } else {
            single_relation_no_joins = false;
        }
        for join in &twj.joins {
            match &join.join_operator {
                JoinOperator::Inner(JoinConstraint::On(_) | JoinConstraint::Using(_))
                | JoinOperator::CrossJoin => {
                    if let Some(names) = relation_names(&join.relation) {
                        for n in names {
                            allowed_qualifiers.insert(n);
                        }
                    }
                }
                JoinOperator::LeftOuter(_) => {}
                _ => {
                    return StatementAnalysis::PureReadNoSlot {
                        reason: FailClosedReason::UnsupportedOuterJoin,
                        primary_table,
                    };
                }
            }
        }
    }

    let Some(selection) = select.selection.as_ref() else {
        return StatementAnalysis::PureReadNoSlot {
            reason: FailClosedReason::NoEligibleEqualityPredicate,
            primary_table,
        };
    };

    let mut raw_slots = Vec::new();
    let mut path = Vec::new();
    collect_top_level_eq_slots(
        selection,
        &mut path,
        &visitor.placeholder_counts,
        single_relation_no_joins,
        &allowed_qualifiers,
        &mut raw_slots,
    );

    if raw_slots.is_empty() {
        return StatementAnalysis::PureReadNoSlot {
            reason: FailClosedReason::NoEligibleEqualityPredicate,
            primary_table,
        };
    }

    let shared_query = Arc::new(*query);
    let mut slots = Vec::with_capacity(raw_slots.len());
    for (slot_id, raw) in raw_slots.into_iter().enumerate() {
        let mut template_query = (*shared_query).clone();
        if replace_slot_in_query(
            &mut template_query,
            &raw.path,
            raw.side,
            raw.inside_cast,
            Expr::Identifier(Ident::new("__ROWTRAP_KEY__")),
        ) {
            let template_str = template_query.to_string();
            let template_hash = fast_hash64(&template_str);

            let precomputed_batch_stmt_names = [
                Arc::from(format!("__rowtrap_b_{template_hash:x}_{slot_id}_i")),
                Arc::from(format!("__rowtrap_b_{template_hash:x}_{slot_id}_u")),
                Arc::from(format!("__rowtrap_b_{template_hash:x}_{slot_id}_t")),
            ];

            slots.push(CandidateSlot {
                slot_id,
                column_name: Arc::from(raw.column_name),
                table_qualifier: raw.table_qualifier.map(Arc::from),
                binding: raw.binding,
                template_sql: Arc::from(template_str),
                template_hash,
                lazy_lateral_sql: [
                    Arc::new(OnceLock::new()),
                    Arc::new(OnceLock::new()),
                    Arc::new(OnceLock::new()),
                ],
                precomputed_batch_stmt_names,
                base_query: shared_query.clone(),
                path: raw.path,
                side: raw.side,
                inside_cast: raw.inside_cast,
            });
        }
    }

    if slots.is_empty() {
        return StatementAnalysis::PureReadNoSlot {
            reason: FailClosedReason::NoEligibleEqualityPredicate,
            primary_table,
        };
    }

    let limit_param_index = shared_query
        .limit
        .as_ref()
        .and_then(bare_limit_placeholder)
        .filter(|idx| visitor.placeholder_counts.get(idx).copied() == Some(1));

    let sql_hash = fast_hash64(trimmed);
    StatementAnalysis::Eligible(AnalyzedSelect {
        original_sql: Arc::from(trimmed),
        sql_hash,
        primary_table,
        query: Box::new((*shared_query).clone()),
        slots,
        max_param_index: visitor.max_placeholder,
        limit_param_index,
    })
}

/// Upper bound (inclusive) for `LIMIT` values the engine may inline as literals into specialized
/// backend batch statements. Larger or non-integer values keep the parameterized `LIMIT $N`.
pub const MAX_INLINE_LIMIT: i64 = 1024;

/// Returns `Some(N)` when `expr` is exactly `$N` or `$N::<integer type>` (optionally parenthesized).
fn bare_limit_placeholder(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::Value(Value::Placeholder(p)) => parse_pg_placeholder(p),
        Expr::Nested(inner) => bare_limit_placeholder(inner),
        Expr::Cast {
            expr: inner,
            data_type,
            format: None,
            ..
        } => {
            let ty = data_type.to_string().to_ascii_lowercase();
            if matches!(
                ty.as_str(),
                "int" | "integer" | "int2" | "int4" | "int8" | "smallint" | "bigint"
            ) {
                bare_limit_placeholder(inner)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn build_parameterized_lateral(
    base_query: &Query,
    path: &[PathStep],
    side: EqSide,
    inside_cast: bool,
    binding: &SlotBinding,
    family: KeyFamily,
) -> Option<String> {
    let mut cloned = base_query.clone();
    let lateral_ref = Expr::CompoundIdentifier(vec![
        Ident::new("__rowtrap_k"),
        Ident::new("__rowtrap_val"),
    ]);
    if !replace_slot_in_query(&mut cloned, path, side, inside_cast, lateral_ref) {
        return None;
    }

    let removed_param = match binding {
        SlotBinding::Placeholder { param_index } => Some(*param_index),
        SlotBinding::Literal(_) => None,
    };
    let mut shifter = PlaceholderShifter {
        removed_param,
        failed: false,
    };
    let _ = VisitMut::visit(&mut cloned, &mut shifter);
    if shifter.failed {
        return None;
    }

    Some(wrap_lateral(&cloned.to_string(), family))
}

impl AnalyzedSelect {
    /// Returns the pre-computed `CROSS JOIN LATERAL` batch SQL for `(slot_id, family)` in O(1) time.
    #[inline]
    pub fn rewrite_parameterized_lateral(
        &self,
        slot_id: usize,
        family: KeyFamily,
    ) -> Option<String> {
        self.slots
            .get(slot_id)?
            .lateral_sql(family)
            .map(|s| s.as_ref().to_owned())
    }

    /// Rewrites this validated SELECT into an inline `ARRAY[...]::type[]` `CROSS JOIN LATERAL` SQL string.
    /// Useful for `EXPLAIN (FORMAT JSON)` verification and direct inspection.
    pub fn rewrite_inline_array_lateral(
        &self,
        slot_id: usize,
        family: KeyFamily,
        canonical_keys: &[String],
    ) -> Option<String> {
        if canonical_keys.is_empty() {
            return None;
        }
        let slot = self.slots.get(slot_id)?;
        if !matches!(slot.binding, SlotBinding::Literal(_)) && self.max_param_index > 1 {
            return None;
        }
        let mut array_elems = String::new();
        for (i, k) in canonical_keys.iter().enumerate() {
            if !family.validate_canonical(k) {
                return None;
            }
            if i > 0 {
                array_elems.push_str(", ");
            }
            match family {
                KeyFamily::Int => array_elems.push_str(k),
                KeyFamily::Uuid | KeyFamily::Text => {
                    array_elems.push('\'');
                    for ch in k.chars() {
                        if ch == '\'' {
                            array_elems.push_str("''");
                        } else {
                            array_elems.push(ch);
                        }
                    }
                    array_elems.push('\'');
                }
            }
        }

        let mut cloned = (*self.query).clone();
        let lateral_ref = Expr::CompoundIdentifier(vec![
            Ident::new("__rowtrap_k"),
            Ident::new("__rowtrap_val"),
        ]);
        if !replace_slot_in_query(
            &mut cloned,
            &slot.path,
            slot.side,
            slot.inside_cast,
            lateral_ref,
        ) {
            return None;
        }
        let sql_type = family.batch_sql_type();
        let inner_sql = cloned.to_string();
        Some(format!(
            "SELECT __rowtrap_k.__rowtrap_idx, __rowtrap_sub.* \
             FROM unnest(ARRAY[{array_elems}]::{sql_type}[]) WITH ORDINALITY AS __rowtrap_k(__rowtrap_val, __rowtrap_idx) \
             CROSS JOIN LATERAL ({inner_sql}) AS __rowtrap_sub \
             ORDER BY __rowtrap_k.__rowtrap_idx"
        ))
    }
}

#[derive(Default)]
struct PurityVisitor {
    stmt_depth: usize,
    /// Row locks are no reason to refuse the query.
    may_lock: bool,
    has_mutation: bool,
    has_lock: bool,
    has_into: bool,
    mutates_session_state: bool,
    volatile_fn: Option<String>,
    placeholder_counts: HashMap<usize, usize>,
    max_placeholder: usize,
}

impl Visitor for PurityVisitor {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<Self::Break> {
        self.stmt_depth += 1;
        if !matches!(statement, Statement::Query(_)) {
            self.has_mutation = true;
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if !query.locks.is_empty() && !self.may_lock {
            self.has_lock = true;
            return ControlFlow::Break(());
        }
        match query.body.as_ref() {
            SetExpr::Insert(_) | SetExpr::Update(_) => {
                self.has_mutation = true;
                return ControlFlow::Break(());
            }
            SetExpr::Select(sel) if sel.into.is_some() => {
                self.has_into = true;
                return ControlFlow::Break(());
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Function(func) => {
                if let Some(last_ident) = func.name.0.last() {
                    let fn_ident = last_ident.value.to_ascii_lowercase();
                    if fn_ident == "set_config" {
                        self.mutates_session_state = true;
                    }
                    if is_volatile_function(&fn_ident) {
                        self.volatile_fn.get_or_insert(fn_ident);
                    }
                }
            }
            Expr::Identifier(ident) if ident.quote_style.is_none() => {
                let low = ident.value.to_ascii_lowercase();
                if SESSION_NILADIC_KEYWORDS.contains(&low.as_str()) {
                    self.volatile_fn.get_or_insert(low);
                }
            }
            Expr::CompoundIdentifier(parts)
                if parts.len() == 2 && parts[0].value.eq_ignore_ascii_case("pg_catalog") =>
            {
                let low = parts[1].value.to_ascii_lowercase();
                if low == "set_config" {
                    self.mutates_session_state = true;
                }
                if is_volatile_function(&low) || SESSION_NILADIC_KEYWORDS.contains(&low.as_str()) {
                    self.volatile_fn.get_or_insert(low);
                }
            }
            Expr::Value(Value::Placeholder(p)) => {
                if let Some(idx) = parse_pg_placeholder(p) {
                    *self.placeholder_counts.entry(idx).or_insert(0) += 1;
                    if idx > self.max_placeholder {
                        self.max_placeholder = idx;
                    }
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

struct PlaceholderShifter {
    removed_param: Option<usize>,
    failed: bool,
}

impl VisitorMut for PlaceholderShifter {
    type Break = ();

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        if let Expr::Value(Value::Placeholder(p)) = expr {
            if let Some(idx) = parse_pg_placeholder(p) {
                match self.removed_param {
                    Some(target) => {
                        if idx == target {
                            self.failed = true;
                            return ControlFlow::Break(());
                        } else if idx < target {
                            *p = format!("${}", idx + 1);
                        }
                    }
                    None => {
                        *p = format!("${}", idx + 1);
                    }
                }
            } else {
                self.failed = true;
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }
}

struct RawSlot {
    column_name: String,
    table_qualifier: Option<String>,
    binding: SlotBinding,
    path: Vec<PathStep>,
    side: EqSide,
    inside_cast: bool,
}

fn collect_top_level_eq_slots(
    expr: &Expr,
    path: &mut Vec<PathStep>,
    placeholder_counts: &HashMap<usize, usize>,
    single_relation_no_joins: bool,
    allowed_qualifiers: &HashSet<String>,
    out: &mut Vec<RawSlot>,
) {
    match expr {
        Expr::Nested(inner) => {
            path.push(PathStep::Nested);
            collect_top_level_eq_slots(
                inner,
                path,
                placeholder_counts,
                single_relation_no_joins,
                allowed_qualifiers,
                out,
            );
            path.pop();
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            path.push(PathStep::AndLeft);
            collect_top_level_eq_slots(
                left,
                path,
                placeholder_counts,
                single_relation_no_joins,
                allowed_qualifiers,
                out,
            );
            path.pop();

            path.push(PathStep::AndRight);
            collect_top_level_eq_slots(
                right,
                path,
                placeholder_counts,
                single_relation_no_joins,
                allowed_qualifiers,
                out,
            );
            path.pop();
        }
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } => {
            if let Some((col_name, qualifier, binding, inside_cast)) = extract_col_and_val(
                left,
                right,
                placeholder_counts,
                single_relation_no_joins,
                allowed_qualifiers,
            ) {
                out.push(RawSlot {
                    column_name: col_name,
                    table_qualifier: qualifier,
                    binding,
                    path: path.clone(),
                    side: EqSide::RightIsValue,
                    inside_cast,
                });
            } else if let Some((col_name, qualifier, binding, inside_cast)) = extract_col_and_val(
                right,
                left,
                placeholder_counts,
                single_relation_no_joins,
                allowed_qualifiers,
            ) {
                out.push(RawSlot {
                    column_name: col_name,
                    table_qualifier: qualifier,
                    binding,
                    path: path.clone(),
                    side: EqSide::LeftIsValue,
                    inside_cast,
                });
            }
        }
        _ => {}
    }
}

fn extract_col_and_val(
    col_expr: &Expr,
    val_expr: &Expr,
    placeholder_counts: &HashMap<usize, usize>,
    single_relation_no_joins: bool,
    allowed_qualifiers: &HashSet<String>,
) -> Option<(String, Option<String>, SlotBinding, bool)> {
    let (qualifier, col_name) = match col_expr {
        Expr::Identifier(ident) => {
            if !single_relation_no_joins && allowed_qualifiers.is_empty() {
                return None;
            }
            (None, ident.value.to_ascii_lowercase())
        }
        Expr::CompoundIdentifier(parts) => match parts.as_slice() {
            [tbl, col] => {
                let q = tbl.value.to_ascii_lowercase();
                if !allowed_qualifiers.contains(&q) {
                    return None;
                }
                (Some(q), col.value.to_ascii_lowercase())
            }
            [_schema, tbl, col] => {
                let q = tbl.value.to_ascii_lowercase();
                if !allowed_qualifiers.contains(&q) {
                    return None;
                }
                (Some(q), col.value.to_ascii_lowercase())
            }
            _ => return None,
        },
        _ => return None,
    };

    let (inner_val, inside_cast) = match val_expr {
        Expr::Cast { expr, .. } => (expr.as_ref(), true),
        other => (other, false),
    };

    let binding = match inner_val {
        Expr::Value(v) => match v {
            Value::Placeholder(p) => {
                let idx = parse_pg_placeholder(p)?;
                if placeholder_counts.get(&idx).copied() != Some(1) {
                    return None;
                }
                SlotBinding::Placeholder { param_index: idx }
            }
            Value::Number(num_str, false) => {
                let parsed = num_str.parse::<i64>().ok()?;
                SlotBinding::Literal(LiteralKey::from_int(parsed))
            }
            Value::SingleQuotedString(s) => {
                if s.len() > rowtrap_wire::MAX_CANDIDATE_KEY_BYTES || s.contains('\0') {
                    return None;
                }
                SlotBinding::Literal(LiteralKey::from_str(s.clone()))
            }
            _ => return None,
        },
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr: inner_num,
        } => match inner_num.as_ref() {
            Expr::Value(Value::Number(num_str, false)) => {
                let neg = format!("-{num_str}").parse::<i64>().ok()?;
                SlotBinding::Literal(LiteralKey::from_int(neg))
            }
            _ => return None,
        },
        _ => return None,
    };

    Some((col_name, qualifier, binding, inside_cast))
}

fn replace_slot_in_query(
    query: &mut Query,
    path: &[PathStep],
    side: EqSide,
    inside_cast: bool,
    replacement: Expr,
) -> bool {
    let SetExpr::Select(select) = query.body.as_mut() else {
        return false;
    };
    let Some(mut cur) = select.selection.as_mut() else {
        return false;
    };
    for step in path {
        cur = match (step, cur) {
            (PathStep::Nested, Expr::Nested(inner)) => inner.as_mut(),
            (PathStep::AndLeft, Expr::BinaryOp { left, .. }) => left.as_mut(),
            (PathStep::AndRight, Expr::BinaryOp { right, .. }) => right.as_mut(),
            _ => return false,
        };
    }
    let Expr::BinaryOp {
        left,
        op: BinaryOperator::Eq,
        right,
    } = cur
    else {
        return false;
    };
    let target_side = match side {
        EqSide::LeftIsValue => left.as_mut(),
        EqSide::RightIsValue => right.as_mut(),
    };
    if inside_cast {
        if let Expr::Cast { expr, .. } = target_side {
            **expr = replacement;
            return true;
        }
        false
    } else {
        *target_side = replacement;
        true
    }
}

fn primary_table_of_factor(factor: &TableFactor) -> Option<String> {
    match factor {
        TableFactor::Table { name, .. } => name.0.last().map(|id| id.value.to_ascii_lowercase()),
        _ => None,
    }
}

fn relation_names(factor: &TableFactor) -> Option<Vec<String>> {
    match factor {
        TableFactor::Table { name, alias, .. } => {
            let mut out = Vec::with_capacity(2);
            if let Some(last) = name.0.last() {
                out.push(last.value.to_ascii_lowercase());
            }
            if let Some(al) = alias {
                out.push(al.name.value.to_ascii_lowercase());
            }
            Some(out)
        }
        _ => None,
    }
}

fn parse_pg_placeholder(p: &str) -> Option<usize> {
    let digits = p.strip_prefix('$')?;
    let idx = digits.parse::<usize>().ok()?;
    if idx >= 1 { Some(idx) } else { None }
}

fn is_volatile_function(lower_name: &str) -> bool {
    VOLATILE_FUNCTION_DENYLIST.contains(&lower_name)
}

fn classify_sql_control_effects(sql: &str) -> (bool, PlanHygieneAction) {
    let mut mutates_session = false;
    let mut hygiene = PlanHygieneAction::None;

    for raw_part in sql.split(';') {
        let sub = strip_leading_sql_comments(raw_part).trim();
        if sub.is_empty() {
            continue;
        }
        if contains_ascii_ident_ci(sub, "set_config") {
            mutates_session = true;
        }
        let mut words = sub.split_whitespace();
        let Some(first) = words.next() else {
            continue;
        };
        if first.eq_ignore_ascii_case("set") || first.eq_ignore_ascii_case("reset") {
            mutates_session = true;
        } else if first.eq_ignore_ascii_case("discard") {
            mutates_session = true;
            hygiene = PlanHygieneAction::ResetAllPlans;
        } else if first.eq_ignore_ascii_case("deallocate") {
            let after_dealloc = sub[first.len()..].trim_start();
            let target_slice = if after_dealloc
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("prepare"))
                && after_dealloc
                    .as_bytes()
                    .get(7)
                    .is_none_or(|b| b.is_ascii_whitespace())
            {
                after_dealloc[7..].trim()
            } else {
                after_dealloc.trim()
            };

            if target_slice.is_empty() || target_slice.eq_ignore_ascii_case("all") {
                hygiene = PlanHygieneAction::ResetAllPlans;
            } else if !matches!(hygiene, PlanHygieneAction::ResetAllPlans) {
                let parsed_name = normalize_pg_identifier(target_slice);
                if parsed_name.is_empty() {
                    hygiene = PlanHygieneAction::ResetAllPlans;
                } else {
                    hygiene = PlanHygieneAction::DeallocateOne(parsed_name);
                }
            }
        } else if first.eq_ignore_ascii_case("alter")
            || first.eq_ignore_ascii_case("drop")
            || first.eq_ignore_ascii_case("create")
            || first.eq_ignore_ascii_case("truncate")
        {
            hygiene = PlanHygieneAction::ResetAllPlans;
        }
    }

    (mutates_session, hygiene)
}

/// What a statement does to the tables that exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SchemaEffect {
    None,
    /// It only creates something temporary, for its own connection.
    Temporary,
    /// `CREATE`, `ALTER`, `DROP` or `TRUNCATE`.
    Permanent,
}

pub fn schema_effect(sql: &str) -> SchemaEffect {
    let effect = |statement: &str| {
        let mut words = strip_leading_sql_comments(statement).split_whitespace();
        let first = words.next().unwrap_or("");
        let is = |word: &str, any_of: &[&str]| any_of.iter().any(|w| word.eq_ignore_ascii_case(w));
        if is(first, &["alter", "drop", "truncate"]) {
            return SchemaEffect::Permanent;
        }
        if !is(first, &["create"]) {
            return SchemaEffect::None;
        }
        match words.find(|w| !is(w, &["or", "replace", "global", "local"])) {
            Some(kind) if is(kind, &["temp", "temporary"]) => SchemaEffect::Temporary,
            _ => SchemaEffect::Permanent,
        }
    };
    sql.split(';').map(effect).max().unwrap_or(SchemaEffect::None)
}

fn strip_leading_sql_comments(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        if let Some(rest) = trimmed.strip_prefix("--") {
            match rest.find('\n') {
                Some(nl) => s = &rest[nl + 1..],
                None => return "",
            }
        } else if let Some(rest) = trimmed.strip_prefix("/*") {
            match rest.find("*/") {
                Some(end) => s = &rest[end + 2..],
                None => return "",
            }
        } else {
            return trimmed;
        }
    }
}

fn contains_ascii_ident_ci(haystack: &str, needle_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for i in 0..=(hb.len() - nb.len()) {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            let before_ok = i == 0 || !is_ident(hb[i - 1]);
            let after_ok = i + nb.len() == hb.len() || !is_ident(hb[i + nb.len()]);
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

fn normalize_pg_identifier(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].replace("\"\"", "\"")
    } else {
        t.split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    }
}

/// Fast deterministic 64-bit FNV-1a hash (zero syscall/random-seed overhead, stable across runs).
#[inline]
pub fn fast_hash64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_tables_do_not_change_the_schema() {
        use SchemaEffect::{None, Permanent, Temporary};
        for (sql, effect) in [
            ("CREATE TABLE t (id int)", Permanent),
            ("create unique index concurrently i on t (a)", Permanent),
            ("-- a comment\nALTER TABLE t ADD c int", Permanent),
            ("DROP TABLE t", Permanent),
            ("TRUNCATE t, u CASCADE", Permanent),
            ("BEGIN; CREATE TEMP TABLE a (b int); CREATE TABLE t (id int)", Permanent),
            ("CREATE TEMP TABLE t (id int)", Temporary),
            ("CREATE LOCAL TEMPORARY TABLE t AS SELECT 1", Temporary),
            ("CREATE OR REPLACE TEMP VIEW v AS SELECT 1", Temporary),
            ("SELECT 'DROP TABLE t'", None),
            ("INSERT INTO t VALUES (1)", None),
            ("DISCARD ALL", None),
            ("", None),
        ] {
            assert_eq!(schema_effect(sql), effect, "{sql}");
        }
    }

    #[test]
    fn test_global_memoized_ast_cache_identity() {
        let sql = "SELECT * FROM order_items WHERE order_id = $1 ORDER BY id";
        let a1 = analyze_sql_cached(sql, Usage::Rewrite);
        let a2 = analyze_sql_cached(sql, Usage::Rewrite);
        assert!(Arc::ptr_eq(&a1, &a2), "memoized cache must return identical Arc pointer");
        assert_eq!(a1.primary_table(), "order_items");

        // Simple Queries with distinct integer literals share the exact same $1 template Arc!
        let (s1, v1) = try_lookup_simple_eq_int_cached("SELECT * FROM order_items WHERE order_id = 1001 ORDER BY id", Usage::Rewrite)
        .expect("normalized simple int");
        let (s2, v2) = try_lookup_simple_eq_int_cached("SELECT * FROM order_items WHERE order_id = 998877 ORDER BY id", Usage::Rewrite)
        .expect("normalized simple int");
        assert_eq!(v1, 1001);
        assert_eq!(v2, 998877);
        assert!(Arc::ptr_eq(&a1, &s1));
        assert!(Arc::ptr_eq(&s1, &s2));
    }

    #[test]
    fn test_sqlalchemy_lhs_param_and_limit_param_rewrite() {
        let sql = "SELECT shipping_events.id, shipping_events.event_type \
                   FROM shipping_events \
                   WHERE $1 = shipping_events.order_id \
                   ORDER BY shipping_events.seq_no DESC, shipping_events.id DESC \
                   LIMIT $2";
        let StatementAnalysis::Eligible(analyzed) = analyze_sql(sql) else {
            panic!("expected Eligible");
        };
        assert_eq!(analyzed.slots.len(), 1);
        assert_eq!(analyzed.slots[0].column_name.as_ref(), "order_id");
        assert_eq!(
            analyzed.slots[0].binding,
            SlotBinding::Placeholder { param_index: 1 }
        );

        let rewritten = analyzed
            .rewrite_parameterized_lateral(0, KeyFamily::Int)
            .unwrap();
        assert!(rewritten.contains(
            "unnest($1::bigint[]) WITH ORDINALITY AS __rowtrap_k(__rowtrap_val, __rowtrap_idx)"
        ));
        assert!(rewritten.contains("WHERE __rowtrap_k.__rowtrap_val = shipping_events.order_id"));
        assert!(rewritten.contains("LIMIT $2"));
        assert!(rewritten.ends_with("ORDER BY __rowtrap_k.__rowtrap_idx"));
    }

    #[test]
    fn test_sqlalchemy_cast_limit_param_inlined_into_specialized_batch() {
        let sql = "SELECT shipping_events.id, shipping_events.seq_no FROM shipping_events \
                   WHERE shipping_events.order_id = $1::BIGINT \
                   ORDER BY shipping_events.seq_no DESC, shipping_events.id DESC LIMIT $2::INTEGER";
        let StatementAnalysis::Eligible(analyzed) = analyze_sql(sql) else {
            panic!("expected Eligible");
        };
        assert_eq!(analyzed.limit_param_index, Some(2));
        let slot = &analyzed.slots[0];
        let inlined = slot
            .lateral_sql_with_inline_limit(KeyFamily::Int, 2, 3)
            .expect("inline LIMIT rewrite");
        assert!(inlined.contains("LIMIT 3)"), "{inlined}");
        assert!(!inlined.contains("$2"), "{inlined}");
        assert!(inlined.contains("unnest($1::bigint[])"));
        assert_eq!(
            slot.limit_specialized_stmt_name(KeyFamily::Int, 3).as_ref(),
            format!("{}_l3", slot.batch_stmt_name(KeyFamily::Int)).as_str()
        );

        // Out-of-range or non-positive limits fall back to the parameterized statement.
        assert!(slot.lateral_sql_with_inline_limit(KeyFamily::Int, 2, 0).is_none());
        assert!(
            slot.lateral_sql_with_inline_limit(KeyFamily::Int, 2, MAX_INLINE_LIMIT + 1)
                .is_none()
        );
        // Wrong limit index is rejected.
        assert!(slot.lateral_sql_with_inline_limit(KeyFamily::Int, 1, 3).is_none());
    }

    #[test]
    fn test_inline_limit_renumbers_remaining_params_densely() {
        // $1 status (kept), $2 target key, $3 LIMIT, $4 OFFSET (kept)
        let sql = "SELECT * FROM order_items WHERE status = $1 AND order_id = $2 \
                   ORDER BY id LIMIT $3 OFFSET $4";
        let StatementAnalysis::Eligible(analyzed) = analyze_sql(sql) else {
            panic!("expected Eligible");
        };
        assert_eq!(analyzed.limit_param_index, Some(3));
        let slot = analyzed
            .slots
            .iter()
            .find(|s| s.column_name.as_ref() == "order_id")
            .expect("order_id slot");
        let inlined = slot
            .lateral_sql_with_inline_limit(KeyFamily::Int, 3, 25)
            .expect("inline LIMIT rewrite");
        assert!(inlined.contains("WHERE status = $2 AND order_id = __rowtrap_k.__rowtrap_val"), "{inlined}");
        assert!(inlined.contains("LIMIT 25 OFFSET $3"), "{inlined}");
        assert!(!inlined.contains("$4"), "{inlined}");
    }

    #[test]
    fn test_limit_placeholder_not_inlinable_when_reused_or_non_integer() {
        let reused = "SELECT * FROM order_items WHERE order_id = $1 AND qty < $2 LIMIT $2";
        let StatementAnalysis::Eligible(a) = analyze_sql(reused) else {
            panic!("expected Eligible");
        };
        assert_eq!(a.limit_param_index, None);

        let literal = "SELECT * FROM order_items WHERE order_id = $1 LIMIT 5";
        let StatementAnalysis::Eligible(b) = analyze_sql(literal) else {
            panic!("expected Eligible");
        };
        assert_eq!(b.limit_param_index, None);

        let text_cast = "SELECT * FROM order_items WHERE order_id = $1 LIMIT $2::TEXT";
        let StatementAnalysis::Eligible(c) = analyze_sql(text_cast) else {
            panic!("expected Eligible");
        };
        assert_eq!(c.limit_param_index, None);
    }

    #[test]
    fn test_second_parameter_target_shifts_first_parameter() {
        let sql = "SELECT * FROM order_items WHERE status = $1 AND order_id = $2 LIMIT $3";
        let StatementAnalysis::Eligible(analyzed) = analyze_sql(sql) else {
            panic!("expected Eligible");
        };
        assert_eq!(analyzed.slots.len(), 2);
        let rewritten = analyzed
            .rewrite_parameterized_lateral(1, KeyFamily::Int)
            .unwrap();
        assert!(rewritten
            .contains("WHERE status = $2 AND order_id = __rowtrap_k.__rowtrap_val LIMIT $3"));
    }

    #[test]
    fn test_simple_query_literal_and_inline_array_rewrite() {
        let sql =
            "SELECT * FROM order_items WHERE order_id = 42 ORDER BY price_cents DESC, id ASC LIMIT 2;";
        let StatementAnalysis::Eligible(analyzed) = analyze_sql(sql) else {
            panic!("expected Eligible");
        };
        assert_eq!(
            analyzed.slots[0].binding,
            SlotBinding::Literal(LiteralKey::from_int(42))
        );

        let inline = analyzed
            .rewrite_inline_array_lateral(
                0,
                KeyFamily::Int,
                &["42".to_owned(), "43".to_owned(), "44".to_owned()],
            )
            .unwrap();
        assert!(inline.contains("unnest(ARRAY[42, 43, 44]::bigint[]) WITH ORDINALITY"));
        assert!(inline.contains(
            "WHERE order_id = __rowtrap_k.__rowtrap_val ORDER BY price_cents DESC, id ASC LIMIT 2"
        ));
    }

    #[test]
    fn test_fail_closed_purity_gate() {
        assert!(matches!(
            analyze_sql("SELECT * FROM order_items WHERE order_id = $1 FOR UPDATE"),
            StatementAnalysis::FailClosed {
                reason: FailClosedReason::LockingClause,
                invalidate_buffer: true,
                ..
            }
        ));

        assert!(matches!(
            analyze_sql("SELECT * FROM order_items WHERE order_id = $1 FOR SHARE"),
            StatementAnalysis::FailClosed {
                reason: FailClosedReason::LockingClause,
                invalidate_buffer: true,
                ..
            }
        ));

        for bad_sql in [
            "SELECT id, random() FROM order_items WHERE order_id = $1",
            "SELECT id, pg_catalog.gen_random_uuid() FROM order_items WHERE order_id = $1",
            "SELECT id FROM order_items WHERE order_id = $1 ORDER BY random()",
            "SELECT nextval('orders_id_seq') FROM order_items WHERE order_id = $1",
            "SELECT pg_sleep(0.01), id FROM order_items WHERE order_id = $1",
        ] {
            assert!(
                matches!(
                    analyze_sql(bad_sql),
                    StatementAnalysis::FailClosed {
                        reason: FailClosedReason::VolatileFunction(_),
                        invalidate_buffer: true,
                        ..
                    }
                ),
                "should reject volatile SQL: {bad_sql}"
            );
        }

        for non_slot_sql in [
            "SELECT * FROM order_items WHERE order_id = $1 OR order_id = 99",
            "SELECT * FROM order_items WHERE NOT (order_id = $1)",
            "SELECT * FROM order_items WHERE order_id = NULL",
        ] {
            assert!(
                matches!(
                    analyze_sql(non_slot_sql),
                    StatementAnalysis::PureReadNoSlot {
                        reason: FailClosedReason::NoEligibleEqualityPredicate,
                        ..
                    }
                ),
                "must not extract slot from: {non_slot_sql}"
            );
        }

        let writable_cte = "WITH d AS (UPDATE order_items SET qty = 1 WHERE id = 5 RETURNING order_id) \
                            SELECT * FROM orders WHERE id = $1";
        assert!(matches!(
            analyze_sql(writable_cte),
            StatementAnalysis::FailClosed {
                reason: FailClosedReason::WritableOrMutatingAst,
                invalidate_buffer: true,
                ..
            }
        ));
    }

    #[test]
    fn test_session_state_rls_and_plan_hygiene_classification() {
        for mutating_sql in [
            "SELECT set_config('app.tenant_id', 'tenant_b', true)",
            "SELECT pg_catalog.set_config('app.tenant_id', 'tenant_b', false)",
            "WITH sw AS (SELECT set_config('app.tenant_id', 'b', true)) SELECT * FROM orders WHERE id = $1",
            "SELECT random(), set_config('app.tenant_id', 'b', false) FROM orders WHERE id = $1",
            "SET app.tenant_id = 'tenant_b'",
            "SET LOCAL app.tenant_id = 'tenant_b'",
            "SET ROLE tenant_admin",
            "SET SESSION AUTHORIZATION 'tenant_b'",
            "RESET app.tenant_id",
            "RESET ALL",
            "DISCARD ALL",
        ] {
            let res = analyze_sql(mutating_sql);
            assert!(
                matches!(
                    res,
                    StatementAnalysis::FailClosed {
                        invalidate_buffer: true,
                        mutates_session_state: true,
                        ..
                    }
                ),
                "expected mutates_session_state=true for: {mutating_sql}, got {res:?}"
            );
        }

        for rls_read_sql in [
            "SELECT * FROM orders WHERE tenant = current_setting('app.tenant_id', true) AND id = $1",
            "SELECT * FROM orders WHERE tenant = pg_catalog.current_setting('app.tenant_id') AND id = $1",
            "SELECT current_user, id FROM orders WHERE id = $1",
            "SELECT session_user, id FROM orders WHERE id = $1",
            "SELECT current_role, id FROM orders WHERE id = $1",
            "SELECT current_schema, id FROM orders WHERE id = $1",
            "SELECT current_schema(), id FROM orders WHERE id = $1",
            "SELECT current_schemas(true), id FROM orders WHERE id = $1",
        ] {
            let res = analyze_sql(rls_read_sql);
            assert!(
                matches!(
                    res,
                    StatementAnalysis::FailClosed {
                        invalidate_buffer: true,
                        ..
                    }
                ),
                "expected FailClosed for session-dependent SQL: {rls_read_sql}, got {res:?}"
            );
        }

        for reset_all_sql in [
            "DISCARD ALL",
            "DISCARD PLANS",
            "DISCARD TEMP",
            "DEALLOCATE ALL",
            "DEALLOCATE PREPARE ALL",
            "ALTER TABLE order_items ADD COLUMN extra_note TEXT",
        ] {
            let res = analyze_sql(reset_all_sql);
            assert_eq!(
                res.plan_hygiene(),
                &PlanHygieneAction::ResetAllPlans,
                "expected ResetAllPlans for: {reset_all_sql}"
            );
        }

        assert_eq!(
            analyze_sql("DEALLOCATE _pg3_1").plan_hygiene(),
            &PlanHygieneAction::DeallocateOne("_pg3_1".to_owned())
        );
        assert_eq!(
            analyze_sql("DEALLOCATE PREPARE \"MyStmt_2\";").plan_hygiene(),
            &PlanHygieneAction::DeallocateOne("MyStmt_2".to_owned())
        );
    }

    #[test]
    fn locks_and_volatile_functions_only_stop_rewrites() {
        for sql in [
            "SELECT * FROM items WHERE order_id = $1 FOR UPDATE",
            "SELECT * FROM items WHERE order_id = $1 FOR NO KEY UPDATE SKIP LOCKED",
            "SELECT id, random() FROM items WHERE order_id = $1",
            "SELECT id, pg_sleep(0.1) FROM items WHERE order_id = $1",
        ] {
            let slots = |usage| match analyze_sql_cached(sql, usage).as_ref() {
                StatementAnalysis::Eligible(a) => a.slots.len(),
                _ => 0,
            };
            // In both orders: the cache must keep them apart.
            assert_eq!([slots(Usage::Rewrite), slots(Usage::Watch), slots(Usage::Rewrite)], [0, 1, 0], "{sql}");
        }
        for sql in [
            "SELECT set_config('app.tenant', '7', false) FROM items WHERE order_id = $1",
            "WITH d AS (DELETE FROM items RETURNING *) SELECT * FROM d WHERE order_id = $1",
            "SELECT * INTO copy FROM items WHERE order_id = $1",
        ] {
            let analysis = analyze_sql_for(sql, Usage::Watch);
            assert!(matches!(analysis, StatementAnalysis::FailClosed { .. }), "{sql}: {analysis:?}");
        }
    }

    #[test]
    fn a_write_ends_a_loop_only_for_the_proxy() {
        let ends = |sql: &str, usage| match analyze_sql_for(sql, usage) {
            StatementAnalysis::FailClosed { invalidate_buffer, .. } => invalidate_buffer,
            other => panic!("{sql}: {other:?}"),
        };
        for sql in [
            "INSERT INTO t (a) VALUES ($1) RETURNING id", "UPDATE t SET a = 1 WHERE id = $1", "DELETE FROM t WHERE id = $1",
            "BEGIN", "START TRANSACTION", "COMMIT", "SAVEPOINT s1", "RELEASE SAVEPOINT s1",
        ] {
            assert_eq!([ends(sql, Usage::Rewrite), ends(sql, Usage::Watch)], [true, false], "{sql}");
        }
        for sql in ["ROLLBACK", "ROLLBACK TO SAVEPOINT s1", "TRUNCATE t", "CREATE TABLE t (a int)", "ALTER TABLE t ADD COLUMN b int"] {
            assert_eq!([ends(sql, Usage::Rewrite), ends(sql, Usage::Watch)], [true, true], "{sql}");
        }
    }
}
