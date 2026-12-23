//! Passive production-safety checks for `rowtrap ci-gate`.
//!
//! An inspector watches one client connection's bytes in both directions and pairs each result
//! with the SQL that produced it. It never sends, delays or changes a message, issues no queries of
//! its own, and is only attached when the gate asks for it: the active proxy never creates one.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use serde::Serialize;
use rowtrap_ast::fast_hash64;
use rowtrap_wire::{FrontendMsg, RawFrame, WireObserver, parse_error_field, parse_error_sqlstate};

use crate::loops::{LoopTracker, PossibleLoop};
use crate::origin::{Origin, OriginTally, split_comments};
use crate::redact::redact_sql;
use crate::shape::sql_shape;
use crate::telemetry::origin_label;

/// Distinct findings listed per category. Further ones are counted, and the reports say so.
pub const MAX_FINDINGS: usize = 500;
const MAX_SQL_CHARS: usize = 4000;
/// Tables named in one finding because the transaction keeps them locked. Further ones are counted.
const MAX_LOCKS_NAMED: usize = 5;
/// Schema of an unqualified name until the client changes its `search_path`.
const DEFAULT_SCHEMA: &str = "public";

/// Relations whose presence marks a query as catalog introspection rather than application SQL.
const CATALOG_NAMES: [&str; 22] = [
    "pg_catalog",
    "information_schema",
    "pg_class",
    "pg_type",
    "pg_attribute",
    "pg_namespace",
    "pg_attrdef",
    "pg_index",
    "pg_indexes",
    "pg_constraint",
    "pg_proc",
    "pg_enum",
    "pg_range",
    "pg_description",
    "pg_collation",
    "pg_extension",
    "pg_roles",
    "pg_database",
    "pg_tables",
    "pg_views",
    "pg_settings",
    "pg_operator",
];

/// Bookkeeping tables that migration tools read in full on every run.
const MIGRATION_TABLES: [&str; 9] = [
    "django_migrations",
    "alembic_version",
    "schema_migrations",
    "_prisma_migrations",
    "__drizzle_migrations",
    "knex_migrations",
    "flyway_schema_history",
    "databasechangelog",
    "goose_db_version",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyPolicy {
    /// Flag a `SELECT` without a row limit once it returns this many rows (`0` disables).
    pub max_unbounded_rows: u64,
    pub block_unsafe_ddl: bool,
    /// List queries that repeat with different values.
    pub find_loops: bool,
    /// Record SQL without its literal values.
    pub redact_literals: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnboundedSelect {
    pub sql: String,
    /// The same query in every run, whatever its values: see [`sql_shape`].
    #[serde(skip)]
    pub shape: String,
    /// Most rows one execution returned.
    pub max_rows: u64,
    /// Executions that reached the threshold (literal values are ignored when grouping).
    pub executions: u64,
    /// Where most of these executions came from, if their SQL has comments that say so.
    #[serde(serialize_with = "origin_label", skip_serializing_if = "Option::is_none")]
    pub origin: Option<Arc<Origin>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DdlRule {
    CreateIndexWithoutConcurrently,
    DropIndexWithoutConcurrently,
    ForeignKeyWithoutNotValid,
    CheckWithoutNotValid,
    AlterColumnType,
}

impl DdlRule {
    pub fn title(self) -> &'static str {
        match self {
            Self::CreateIndexWithoutConcurrently => "CREATE INDEX without CONCURRENTLY",
            Self::DropIndexWithoutConcurrently => "DROP INDEX without CONCURRENTLY",
            Self::ForeignKeyWithoutNotValid => "FOREIGN KEY added without NOT VALID",
            Self::CheckWithoutNotValid => "CHECK constraint added without NOT VALID",
            Self::AlterColumnType => "ALTER COLUMN ... TYPE",
        }
    }

    pub fn risk(self) -> &'static str {
        match self {
            Self::CreateIndexWithoutConcurrently => {
                "Takes a SHARE lock: every write to the table waits until the index is built."
            }
            Self::DropIndexWithoutConcurrently => {
                "Takes an ACCESS EXCLUSIVE lock: reads and writes on the table wait, and queue behind any long-running query."
            }
            Self::ForeignKeyWithoutNotValid => {
                "Takes a SHARE ROW EXCLUSIVE lock on both tables: writes wait while every existing row is checked."
            }
            Self::CheckWithoutNotValid => {
                "Takes an ACCESS EXCLUSIVE lock: reads and writes wait while every existing row is checked."
            }
            Self::AlterColumnType => {
                "Takes an ACCESS EXCLUSIVE lock: reads and writes wait. It may also rewrite the whole table, depending on the types: widening a varchar does not, int to bigint does."
            }
        }
    }

    /// Whether the statement's own lock makes reads wait, not only writes.
    pub fn blocks_reads(self) -> bool {
        match self {
            Self::CreateIndexWithoutConcurrently | Self::ForeignKeyWithoutNotValid => false,
            Self::DropIndexWithoutConcurrently | Self::CheckWithoutNotValid | Self::AlterColumnType => true,
        }
    }

    pub fn fix(self) -> &'static str {
        match self {
            Self::CreateIndexWithoutConcurrently => {
                "Use CREATE INDEX CONCURRENTLY, outside a transaction."
            }
            Self::DropIndexWithoutConcurrently => {
                "Use DROP INDEX CONCURRENTLY, outside a transaction."
            }
            Self::ForeignKeyWithoutNotValid | Self::CheckWithoutNotValid => {
                "Add the constraint with NOT VALID, then run VALIDATE CONSTRAINT in a later transaction."
            }
            Self::AlterColumnType => {
                "If it rewrites the table, add a new column, backfill it in batches, then switch over."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsafeDdl {
    pub rule: DdlRule,
    pub sql: String,
    pub table: Option<String>,
    /// Includes the locks that earlier statements of the same transaction still hold.
    pub lock_risk: String,
    pub fix: &'static str,
}

impl UnsafeDdl {
    /// Earlier statements of the transaction hold a stronger lock than this one takes.
    pub fn is_escalated(&self) -> bool {
        self.lock_risk != self.rule.risk()
    }

    /// Whether reads wait too, not only writes.
    pub fn blocks_reads(&self) -> bool {
        self.rule.blocks_reads() || self.is_escalated()
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SafetyFindings {
    pub unbounded_selects: Vec<UnboundedSelect>,
    pub unsafe_ddl: Vec<UnsafeDdl>,
    /// Statements that match a rule but only lock a table created earlier in this run, which the
    /// deployed application cannot be using yet. Reported so that a clean result is never misread.
    pub ddl_on_new_tables: u64,
    /// Loops without a parent query, including those that turned out to be part of an N+1 chain:
    /// the report removes them.
    pub possible_loops: Vec<PossibleLoop>,
    /// Distinct findings seen, including any beyond [`MAX_FINDINGS`] that are not listed.
    pub unbounded_selects_total: u64,
    pub unsafe_ddl_total: u64,
    pub possible_loops_total: u64,
}

impl SafetyFindings {
    /// One sentence per category whose list was cut short.
    pub fn truncation_notices(&self) -> Vec<String> {
        [
            (self.unbounded_selects.len(), self.unbounded_selects_total, "unbounded SELECTs"),
            (self.unsafe_ddl.len(), self.unsafe_ddl_total, "unsafe migration statements"),
            (self.possible_loops.len(), self.possible_loops_total, "possible loops"),
        ]
        .into_iter()
        .filter(|(listed, total, _)| *total > *listed as u64)
        .map(|(listed, total, what)| {
            format!("Truncated: {total} distinct {what} were found; only the first {listed} are listed.")
        })
        .collect()
    }
}

/// Findings shared by every connection of one gate run.
#[derive(Debug)]
pub struct SafetyLog {
    policy: SafetyPolicy,
    state: Mutex<LogState>,
}

#[derive(Debug, Default)]
struct LogState {
    findings: SafetyFindings,
    /// Fingerprint hash -> position in the list (`None` once the list is full).
    select_index: HashMap<u64, Option<usize>>,
    /// For each listed `SELECT`, in the same order.
    select_origins: Vec<OriginTally>,
    /// Shape -> position in the list (`None` once the list is full), and the origins of each.
    loop_index: HashMap<Arc<str>, Option<usize>>,
    loop_origins: Vec<OriginTally>,
    ddl_seen: HashSet<(DdlRule, u64)>,
    /// Committed by any connection of the run.
    relations: RunRelations,
    /// The run created a database, so its connections may not all use the same one: a table that is
    /// new in a shadow or test database says nothing about its namesake elsewhere.
    several_databases: bool,
}

/// Tables and indexes created since the gate started. Every name carries its schema.
#[derive(Debug, Clone, Default)]
struct RunRelations {
    created: HashSet<TableName>,
    /// Names that belonged to a relation from before the run. The application may be using them, so
    /// a new table that takes one over is treated like the old one.
    replaced: HashSet<TableName>,
}

impl RunRelations {
    fn apply(&mut self, change: &Change) {
        match change {
            Change::Create(name) => {
                if !self.replaced.contains(name) {
                    self.created.insert(name.clone());
                }
            }
            Change::CreateIndex { index, table } => {
                if self.created.contains(table) && !self.replaced.contains(index) {
                    self.created.insert(index.clone());
                }
            }
            Change::Drop(name) => {
                if !self.created.remove(name) {
                    self.replaced.insert(name.clone());
                }
            }
            Change::Rename { from, to } => {
                if !self.created.remove(from) {
                    self.replaced.insert(from.clone());
                    self.created.remove(to);
                } else if !self.replaced.contains(to) {
                    self.created.insert(to.clone());
                }
            }
        }
    }
}

/// One schema change, with every name resolved to its schema.
#[derive(Debug, Clone)]
enum Change {
    Create(TableName),
    CreateIndex { index: TableName, table: TableName },
    Drop(TableName),
    Rename { from: TableName, to: TableName },
}

impl SafetyLog {
    pub fn new(policy: SafetyPolicy) -> Arc<Self> {
        Arc::new(Self {
            policy,
            state: Mutex::default(),
        })
    }

    /// `None` when all checks are off, so nothing is attached at all.
    pub fn observer(self: &Arc<Self>) -> Option<Box<dyn WireObserver>> {
        (self.policy.max_unbounded_rows > 0 || self.policy.block_unsafe_ddl || self.policy.find_loops)
            .then(|| Box::new(SafetyInspector::new(self.clone())) as Box<dyn WireObserver>)
    }

    /// Findings so far: largest result sets first, DDL in execution order.
    pub fn findings(&self) -> SafetyFindings {
        let mut findings = self
            .state
            .lock()
            .map(|s| {
                let mut findings = SafetyFindings {
                    unbounded_selects_total: s.select_index.len() as u64,
                    unsafe_ddl_total: s.ddl_seen.len() as u64,
                    possible_loops_total: s.loop_index.len() as u64,
                    ..s.findings.clone()
                };
                for (select, origins) in findings.unbounded_selects.iter_mut().zip(&s.select_origins) {
                    select.origin = origins.most_common().cloned();
                }
                for (found, origins) in findings.possible_loops.iter_mut().zip(&s.loop_origins) {
                    found.origin = origins.most_common().cloned();
                }
                findings
            })
            .unwrap_or_default();
        findings
            .unbounded_selects
            .sort_by(|a, b| b.max_rows.cmp(&a.max_rows).then_with(|| a.sql.cmp(&b.sql)));
        findings
            .possible_loops
            .sort_by(|a, b| b.longest.cmp(&a.longest).then_with(|| a.sql.cmp(&b.sql)));
        findings
    }

    /// SQL as it may be recorded: without values unless they were explicitly asked for.
    fn shown(&self, sql: &str) -> String {
        if self.policy.redact_literals {
            truncate(&redact_sql(sql))
        } else {
            truncate(sql)
        }
    }

    fn record_select(&self, stmt: &Statement, rows: u64) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let state = &mut *guard;
        let key = fast_hash64(&stmt.fingerprint);
        let next = state.findings.unbounded_selects.len();
        if let Some(&seen) = state.select_index.get(&key) {
            if let Some(i) = seen {
                let found = &mut state.findings.unbounded_selects[i];
                found.executions += 1;
                found.max_rows = found.max_rows.max(rows);
                state.select_origins[i].add(stmt.origin.as_ref());
            }
        } else {
            state.select_index.insert(key, (next < MAX_FINDINGS).then_some(next));
            if next >= MAX_FINDINGS {
                return;
            }
            state.findings.unbounded_selects.push(UnboundedSelect {
                sql: self.shown(&stmt.sql),
                shape: sql_shape(&stmt.sql),
                max_rows: rows,
                executions: 1,
                origin: None,
            });
            let mut origins = OriginTally::default();
            origins.add(stmt.origin.as_ref());
            state.select_origins.push(origins);
        }
    }

    fn record_loop(&self, stmt: &Statement, executions: u64) {
        let (Some(shape), Ok(mut guard)) = (&stmt.loop_shape, self.state.lock()) else {
            return;
        };
        let state = &mut *guard;
        let next = state.findings.possible_loops.len();
        let at = *state
            .loop_index
            .entry(shape.clone())
            .or_insert((next < MAX_FINDINGS).then_some(next));
        let Some(at) = at else { return };
        if at == next {
            state.findings.possible_loops.push(PossibleLoop {
                sql: self.shown(&stmt.sql),
                shape: shape.to_string(),
                longest: 0,
                loops: 0,
                executions: 0,
                origin: None,
            });
            state.loop_origins.push(OriginTally::default());
        }
        let found = &mut state.findings.possible_loops[at];
        found.longest = found.longest.max(executions);
        found.loops += 1;
        found.executions += executions;
        state.loop_origins[at].add(stmt.origin.as_ref());
    }

    /// Makes a connection's committed changes visible to the others.
    fn publish(&self, changes: &[Change]) {
        if let Ok(mut state) = self.state.lock() {
            for change in changes {
                state.relations.apply(change);
            }
        }
    }

    fn database_created(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.several_databases = true;
        }
    }

    /// Relations created by the whole run, or `None` if connections cannot be compared.
    fn shared_relations(&self) -> Option<RunRelations> {
        let state = self.state.lock().ok()?;
        (!state.several_databases).then(|| state.relations.clone())
    }

    fn record_ddl_on_new_table(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.findings.ddl_on_new_tables += 1;
        }
    }

    fn record_ddl(&self, rule: DdlRule, table: Option<&TableName>, sql: &str, held: &HeldLocks) {
        let shown = self.shown(sql);
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        // The same statement can run again in a transaction that holds more: report the worse case.
        if !held.is_empty()
            && let Some(found) = state.findings.unsafe_ddl.iter_mut().find(|d| {
                d.rule == rule && d.sql == shown && d.lock_risk == rule.risk()
            })
        {
            found.lock_risk = held.risk(rule);
        }
        if state.ddl_seen.insert((rule, fast_hash64(&shown)))
            && state.findings.unsafe_ddl.len() < MAX_FINDINGS
        {
            state.findings.unsafe_ddl.push(UnsafeDdl {
                rule,
                sql: shown,
                table: table.map(TableName::display),
                lock_risk: held.risk(rule),
                fix: rule.fix(),
            });
        }
    }
}

/// `ACCESS EXCLUSIVE` locks that earlier statements of the transaction took on tables from before
/// the run. PostgreSQL keeps them until the transaction ends, so they last through this statement.
#[derive(Debug, Default)]
struct HeldLocks {
    /// The table that the statement itself is about, if it is one of them.
    same: Option<String>,
    others: Vec<String>,
}

impl HeldLocks {
    fn is_empty(&self) -> bool {
        self.same.is_none() && self.others.is_empty()
    }

    fn risk(&self, rule: DdlRule) -> String {
        let mut names = self.others.iter().take(MAX_LOCKS_NAMED).cloned().collect::<Vec<_>>().join(", ");
        if self.others.len() > MAX_LOCKS_NAMED {
            names += &format!(" and {} more", self.others.len() - MAX_LOCKS_NAMED);
        }
        match &self.same {
            None if names.is_empty() => rule.risk().to_owned(),
            None => format!(
                "{} An earlier statement in this transaction also took an ACCESS EXCLUSIVE lock on {names}, which PostgreSQL holds until COMMIT: both reads and writes on {names} wait during this index build.",
                rule.risk()
            ),
            Some(table) => {
                let mut risk = format!(
                    "An earlier statement in this transaction took an ACCESS EXCLUSIVE lock on {table}, which PostgreSQL holds until COMMIT: both reads and writes on {table} wait during the whole index build, not only writes."
                );
                if !names.is_empty() {
                    risk += &format!(" The same goes for {names}.");
                }
                risk
            }
        }
    }
}

fn truncate(sql: &str) -> String {
    match sql.char_indices().nth(MAX_SQL_CHARS) {
        Some((i, _)) => format!("{}...", &sql[..i]),
        None => sql.to_owned(),
    }
}

// -------------------------------------------------------------------------------------------
// SQL classification
// -------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token {
    /// Unquoted identifier or keyword, lower-cased.
    Word(String),
    /// Quoted identifier: never a keyword.
    Quoted(String),
    /// String, number or parameter.
    Value,
    Punct(char),
}

impl Token {
    fn is(&self, keyword: &str) -> bool {
        matches!(self, Self::Word(w) if w == keyword)
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Word(s) | Self::Quoted(s) => Some(s),
            _ => None,
        }
    }
}

/// Splits SQL into `;`-separated statements, each with its source text and tokens. Comments,
/// strings, quoted identifiers and dollar-quoted bodies can never be mistaken for keywords.
pub(crate) fn lex(sql: &str) -> Vec<(&str, Vec<Token>)> {
    let b = sql.as_bytes();
    let (mut out, mut tokens) = (Vec::new(), Vec::new());
    let (mut i, mut start) = (0, 0);
    while i < b.len() {
        let c = b[i];
        match c {
            _ if c.is_ascii_whitespace() => i += 1,
            b'-' if b.get(i + 1) == Some(&b'-') => {
                i = find(b, i, b"\n").map_or(b.len(), |e| e + 1);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => i = skip_block_comment(b, i),
            b'\'' => {
                let escapes = matches!(tokens.last(), Some(Token::Word(w)) if w == "e")
                    && i > 0
                    && b[i - 1].eq_ignore_ascii_case(&b'e');
                if escapes {
                    tokens.pop();
                }
                i = skip_quoted(b, i, b'\'', escapes);
                tokens.push(Token::Value);
            }
            b'"' => {
                let end = skip_quoted(b, i, b'"', false);
                let inner = sql.get(i + 1..end.saturating_sub(1)).unwrap_or("");
                tokens.push(Token::Quoted(inner.replace("\"\"", "\"")));
                i = end;
            }
            b'$' => {
                i = dollar_quote_end(b, i).unwrap_or_else(|| {
                    let word = b[i + 1..]
                        .iter()
                        .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_');
                    i + 1 + word.count()
                });
                tokens.push(Token::Value);
            }
            _ if c.is_ascii_digit() => {
                while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'.' | b'_')) {
                    i += 1;
                }
                tokens.push(Token::Value);
            }
            _ if c.is_ascii_alphabetic() || c == b'_' || !c.is_ascii() => {
                let s = i;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric()
                        || matches!(b[i], b'_' | b'$')
                        || !b[i].is_ascii())
                {
                    i += 1;
                }
                tokens.push(Token::Word(sql[s..i].to_lowercase()));
            }
            b';' => {
                if !tokens.is_empty() {
                    out.push((sql[start..i].trim(), std::mem::take(&mut tokens)));
                }
                i += 1;
                start = i;
            }
            _ => {
                tokens.push(Token::Punct(c as char));
                i += 1;
            }
        }
    }
    if !tokens.is_empty() {
        out.push((sql[start..].trim(), tokens));
    }
    out
}

/// End of the `$tag$ ... $tag$` string starting at `start`, or `None` if it is a `$1` parameter.
pub(crate) fn dollar_quote_end(b: &[u8], start: usize) -> Option<usize> {
    let tag_len = b[start + 1..]
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_' || !c.is_ascii())
        .count();
    let tag_end = start + 1 + tag_len;
    if b.get(tag_end) != Some(&b'$') || b.get(start + 1).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let tag = &b[start..=tag_end];
    Some(find(b, tag_end + 1, tag).map_or(b.len(), |e| e + tag.len()))
}

pub(crate) fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let hay = b.get(from..)?;
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

pub(crate) fn skip_block_comment(b: &[u8], start: usize) -> usize {
    let (mut i, mut depth) = (start, 0usize);
    while i < b.len() {
        if b[i..].starts_with(b"/*") {
            depth += 1;
            i += 2;
        } else if b[i..].starts_with(b"*/") {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    b.len()
}

pub(crate) fn skip_quoted(b: &[u8], start: usize, quote: u8, backslash_escapes: bool) -> usize {
    let mut i = start + 1;
    while i < b.len() {
        if backslash_escapes && b[i] == b'\\' {
            i += 2;
        } else if b[i] == quote {
            if b.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    b.len()
}

/// Tokens outside any parentheses.
fn top_level(tokens: &[Token]) -> Vec<&Token> {
    let mut depth = 0usize;
    tokens
        .iter()
        .filter(|t| match t {
            Token::Punct('(') => {
                depth += 1;
                false
            }
            Token::Punct(')') => {
                depth = depth.saturating_sub(1);
                false
            }
            _ => depth == 0,
        })
        .collect()
}

/// A row-returning `SELECT` with no limit of its own. A `LIMIT` inside a subquery or CTE does not
/// bound the outer result.
fn is_unbounded_select(tokens: &[Token]) -> bool {
    let parenthesized = tokens.first() == Some(&Token::Punct('('));
    // `(SELECT ... LIMIT 5) UNION (...)`: there is no outer level to inspect, so look everywhere.
    let scope: Vec<&Token> = if parenthesized {
        tokens.iter().collect()
    } else {
        top_level(tokens)
    };
    let main_verb = scope.iter().find(|t| {
        ["select", "insert", "update", "delete", "merge", "values"]
            .iter()
            .any(|k| t.is(k))
    });
    let starts_query =
        parenthesized || tokens.first().is_some_and(|t| t.is("select") || t.is("with"));
    if !starts_query || !main_verb.is_some_and(|t| t.is("select")) {
        return false;
    }
    let bounded = scope.iter().enumerate().any(|(i, t)| {
        let next = scope.get(i + 1);
        (t.is("limit") && !next.is_some_and(|n| n.is("all") || n.is("null")))
            || (t.is("fetch") && next.is_some_and(|n| n.is("first") || n.is("next")))
    });
    !bounded && !is_introspection(tokens)
}

fn is_introspection(tokens: &[Token]) -> bool {
    tokens
        .iter()
        .filter_map(Token::name)
        .any(|n| CATALOG_NAMES.contains(&n) || MIGRATION_TABLES.contains(&n))
}

/// A `SELECT` that filters application tables by some value.
fn is_lookup(tokens: &[Token]) -> bool {
    let filter = tokens.iter().position(|t| t.is("where"));
    tokens.first().is_some_and(|t| t.is("select") || t.is("with"))
        && filter.is_some_and(|at| tokens[at..].contains(&Token::Value))
        && !["insert", "update", "delete", "merge"].iter().any(|verb| {
            // `FOR UPDATE` and `FOR NO KEY UPDATE` only lock.
            tokens.iter().enumerate().any(|(i, t)| {
                t.is(verb) && !(i > 0 && (tokens[i - 1].is("for") || tokens[i - 1].is("key")))
            })
        })
        && !is_introspection(tokens)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TableName {
    schema: Option<String>,
    name: String,
}

impl TableName {
    fn display(&self) -> String {
        match &self.schema {
            Some(s) => format!("{s}.{}", self.name),
            None => self.name.clone(),
        }
    }

    fn same_as(&self, other: &Self) -> bool {
        self.name == other.name
            && match (&self.schema, &other.schema) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

/// Forward-only view over one statement's tokens.
struct Cursor<'a> {
    rest: &'a [Token],
}

impl Cursor<'_> {
    fn eat(&mut self, keyword: &str) -> bool {
        let hit = self.rest.first().is_some_and(|t| t.is(keyword));
        if hit {
            self.rest = &self.rest[1..];
        }
        hit
    }

    fn eat_all(&mut self, keywords: &[&str]) -> bool {
        let hit = keywords.len() <= self.rest.len()
            && keywords.iter().zip(self.rest).all(|(k, t)| t.is(k));
        if hit {
            self.rest = &self.rest[keywords.len()..];
        }
        hit
    }

    fn name(&mut self) -> Option<String> {
        let name = self.rest.first()?.name()?.to_owned();
        self.rest = &self.rest[1..];
        Some(name)
    }

    /// `a, b.c, ...`
    fn tables(&mut self) -> Vec<TableName> {
        let mut names = Vec::new();
        while let Some(name) = self.table() {
            names.push(name);
            if self.rest.first() != Some(&Token::Punct(',')) {
                break;
            }
            self.rest = &self.rest[1..];
        }
        names
    }

    /// The new name in `... RENAME TO name`; renamed columns and constraints do not count.
    fn renames_to(&self) -> Option<String> {
        match self.rest {
            [rename, to, name, ..] if rename.is("rename") && to.is("to") => {
                name.name().map(str::to_owned)
            }
            _ => None,
        }
    }

    fn table(&mut self) -> Option<TableName> {
        let mut parts = vec![self.rest.first()?.name()?.to_owned()];
        self.rest = &self.rest[1..];
        while let [Token::Punct('.'), next, ..] = self.rest {
            parts.push(next.name()?.to_owned());
            self.rest = &self.rest[2..];
        }
        let name = parts.pop()?;
        Some(TableName {
            schema: parts.pop(),
            name,
        })
    }
}

/// What a statement changes about later ones, with names as they are written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Effect {
    CreateTable(TableName),
    CreateTempTable(TableName),
    CreateIndex(String),
    Drop(Vec<TableName>),
    RenameTo(String),
    CreateDatabase,
    Savepoint(String),
    /// `RELEASE`: what was done since the savepoint now belongs to what surrounds it.
    Release(String),
    RollbackTo(String),
    /// First schema on the new `search_path`, or `None` if it cannot be read from the statement.
    SearchPath(Option<String>),
}

impl From<Effect> for Ddl {
    fn from(effect: Effect) -> Self {
        Self {
            effect: Some(effect),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Ddl {
    rules: Vec<DdlRule>,
    table: Option<TableName>,
    effect: Option<Effect>,
    /// `IF [NOT] EXISTS` can turn the whole statement into a no-op, announced by a notice.
    skippable: bool,
}

fn classify_ddl(tokens: &[Token]) -> Option<Ddl> {
    let mut c = Cursor { rest: tokens };
    if c.eat("create") {
        c.eat("unique");
        if c.eat("index") {
            let concurrently = c.eat("concurrently");
            let skippable = c.eat_all(&["if", "not", "exists"]);
            let on = c.rest.iter().position(|t| t.is("on"))?;
            let index = if on > 0 { c.name() } else { None };
            c.rest = &c.rest[on.saturating_sub(usize::from(index.is_some())) + 1..];
            c.eat("only");
            return Some(Ddl {
                rules: if concurrently {
                    vec![]
                } else {
                    vec![DdlRule::CreateIndexWithoutConcurrently]
                },
                table: c.table(),
                effect: index.map(Effect::CreateIndex),
                skippable,
            });
        }
        if c.eat("database") {
            return Some(Effect::CreateDatabase.into());
        }
        let _ = c.eat("global") || c.eat("local");
        let temporary = c.eat("temp") || c.eat("temporary");
        c.eat("unlogged");
        if c.eat("table") || c.eat_all(&["materialized", "view"]) {
            let skippable = c.eat_all(&["if", "not", "exists"]);
            let effect = if temporary {
                Effect::CreateTempTable
            } else {
                Effect::CreateTable
            };
            return Some(Ddl {
                effect: c.table().map(effect),
                skippable,
                ..Ddl::default()
            });
        }
        return None;
    }
    if c.eat_all(&["drop", "index"]) {
        let concurrently = c.eat("concurrently");
        return Some(Ddl {
            rules: if concurrently {
                vec![]
            } else {
                vec![DdlRule::DropIndexWithoutConcurrently]
            },
            skippable: c.eat_all(&["if", "exists"]),
            effect: Some(Effect::Drop(c.tables())),
            table: None,
        });
    }
    if c.eat_all(&["drop", "table"]) || c.eat_all(&["drop", "materialized", "view"]) {
        return Some(Ddl {
            skippable: c.eat_all(&["if", "exists"]),
            effect: Some(Effect::Drop(c.tables())),
            ..Ddl::default()
        });
    }
    if c.eat_all(&["alter", "index"]) {
        c.eat_all(&["if", "exists"]);
        return Some(Ddl {
            table: c.table(),
            effect: c.renames_to().map(Effect::RenameTo),
            ..Ddl::default()
        });
    }
    if c.eat_all(&["alter", "table"]) {
        c.eat_all(&["if", "exists"]);
        c.eat("only");
        let table = c.table();
        let effect = c.renames_to().map(Effect::RenameTo);
        let mut rules: Vec<DdlRule> = Vec::new();
        for action in split_actions(c.rest) {
            if let Some(rule) = alter_action_rule(&action) {
                if !rules.contains(&rule) {
                    rules.push(rule);
                }
            }
        }
        return Some(Ddl {
            rules,
            table,
            effect,
            skippable: false,
        });
    }
    classify_session_control(c).map(Ddl::from)
}

/// What a statement locks in `ACCESS EXCLUSIVE` mode until its transaction ends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ExclusiveLocks {
    tables: Vec<TableName>,
    /// Dropped indexes: the lock is on their table, which the statement does not name.
    tables_of_indexes: Vec<TableName>,
}

/// Reads `ALTER TABLE`, `DROP TABLE`, `DROP INDEX`, `TRUNCATE` and `LOCK TABLE`.
fn classify_locks(tokens: &[Token]) -> ExclusiveLocks {
    let mut c = Cursor { rest: tokens };
    let mut locks = ExclusiveLocks::default();
    if c.eat_all(&["alter", "table"]) {
        c.eat_all(&["if", "exists"]);
        c.eat("only");
        let Some(table) = c.table() else {
            return locks;
        };
        // The strongest lock that one of the actions needs is taken for all of them.
        if !split_actions(c.rest).iter().all(|a| takes_weaker_lock(a)) {
            locks.tables.push(table);
        }
        if c.eat_all(&["attach", "partition"]) || c.eat_all(&["detach", "partition"]) {
            locks.tables.extend(c.table());
        }
    } else if c.eat_all(&["drop", "index"]) {
        if !c.eat("concurrently") {
            c.eat_all(&["if", "exists"]);
            locks.tables_of_indexes = c.tables();
        }
    } else if c.eat_all(&["drop", "table"]) {
        c.eat_all(&["if", "exists"]);
        locks.tables = c.tables();
    } else if c.eat("truncate") {
        c.eat("table");
        c.eat("only");
        locks.tables = c.tables();
    } else if c.eat("lock") {
        c.eat("table");
        c.eat("only");
        let tables = c.tables();
        if !c.eat("in") || c.eat_all(&["access", "exclusive"]) {
            locks.tables = tables;
        }
    }
    locks
}

/// `ALTER TABLE` actions that let reads continue. Every other one takes `ACCESS EXCLUSIVE`.
/// Parentheses are left out of `action`, so `SET (fillfactor = 70)` is just `SET`.
fn takes_weaker_lock(action: &[&Token]) -> bool {
    let word = |i: usize, k: &str| action.get(i).is_some_and(|t| t.is(k));
    let options = |i: usize| action.len() == i + 1 && (word(i, "set") || word(i, "reset"));
    if word(0, "add") {
        let at = if word(1, "constraint") { 3 } else { 1 };
        return word(at, "foreign") && word(at + 1, "key");
    }
    if word(0, "alter") {
        let at = if word(1, "column") { 3 } else { 2 };
        return options(at) || (word(at, "set") && word(at + 1, "statistics"));
    }
    if word(0, "enable") || word(0, "disable") {
        let at = if word(1, "always") || word(1, "replica") { 2 } else { 1 };
        return word(at, "trigger");
    }
    options(0)
        || (word(0, "validate") && word(1, "constraint"))
        || (word(0, "cluster") && word(1, "on"))
        || (word(0, "set") && word(1, "without") && word(2, "cluster"))
        || (word(0, "attach") && word(1, "partition"))
}

/// Statements that decide whether earlier changes last, and which schema a bare name means.
fn classify_session_control(mut c: Cursor) -> Option<Effect> {
    if c.eat("savepoint") {
        return c.name().map(Effect::Savepoint);
    }
    if c.eat("release") {
        c.eat("savepoint");
        return c.name().map(Effect::Release);
    }
    if c.eat("rollback") {
        let _ = c.eat("work") || c.eat("transaction");
        if !c.eat("to") {
            return None;
        }
        c.eat("savepoint");
        return c.name().map(Effect::RollbackTo);
    }
    if c.eat("reset") || c.eat("discard") {
        return (c.eat("all") || c.eat("search_path"))
            .then(|| Effect::SearchPath(Some(DEFAULT_SCHEMA.to_owned())));
    }
    if c.eat("set") {
        // `SET LOCAL` ends with the transaction, so names are not resolved after it.
        let local = c.eat("local");
        c.eat("session");
        if !c.eat("search_path") {
            return None;
        }
        let first = c.rest[c.rest.len().min(1)..]
            .iter()
            .find(|t| !matches!(t, Token::Punct(',')) && t.name() != Some("$user"));
        let schema = match first {
            Some(t) if t.is("default") => Some(DEFAULT_SCHEMA.to_owned()),
            Some(t) => t.name().map(str::to_owned),
            None => None,
        };
        return Some(Effect::SearchPath(schema.filter(|_| !local)));
    }
    None
}

/// `SELECT set_config('search_path', ...)`: the new path is a value, so it is not read.
fn sets_path_by_function(sql: &str, tokens: &[Token]) -> bool {
    tokens.iter().any(|t| t.is("set_config")) && sql.contains("search_path")
}

/// `ALTER TABLE` actions: the comma-separated parts outside parentheses, without the nested tokens.
fn split_actions(tokens: &[Token]) -> Vec<Vec<&Token>> {
    top_level(tokens)
        .split(|t| **t == Token::Punct(','))
        .map(<[&Token]>::to_vec)
        .collect()
}

fn alter_action_rule(action: &[&Token]) -> Option<DdlRule> {
    let word = |i: usize, k: &str| action.get(i).is_some_and(|t| t.is(k));
    if word(0, "add") {
        // `ADD CONSTRAINT name FOREIGN KEY ...` or the unnamed `ADD FOREIGN KEY ...`.
        let at = if word(1, "constraint") { 3 } else { 1 };
        let not_valid = action
            .windows(2)
            .any(|w| w[0].is("not") && w[1].is("valid"));
        if not_valid {
            return None;
        }
        if word(at, "foreign") && word(at + 1, "key") {
            return Some(DdlRule::ForeignKeyWithoutNotValid);
        }
        return word(at, "check").then_some(DdlRule::CheckWithoutNotValid);
    }
    if word(0, "alter") {
        // `ALTER [COLUMN] name [SET DATA] TYPE ...`
        let at = if word(1, "column") { 3 } else { 2 };
        let is_type = word(at, "type")
            || (word(at, "set") && word(at + 1, "data") && word(at + 2, "type"));
        return is_type.then_some(DdlRule::AlterColumnType);
    }
    None
}

#[derive(Debug)]
struct Statement {
    sql: String,
    /// Token text with literals removed, so one query with different values is one finding.
    fingerprint: String,
    unbounded_select: bool,
    /// Set if a loop could be made of this query: it reads the application's tables by a value.
    loop_shape: Option<Arc<str>>,
    /// Only read for a `SELECT`.
    origin: Option<Arc<Origin>>,
    ddl: Option<Ddl>,
    locks: ExclusiveLocks,
}

fn classify(sql: &str, find_loops: bool) -> Vec<Arc<Statement>> {
    let statements = lex(sql);
    let is_only_one = statements.len() == 1;
    statements
        .into_iter()
        .map(|(text, tokens)| {
            let unbounded_select = is_unbounded_select(&tokens);
            let loop_shape = (find_loops && is_lookup(&tokens)).then(|| Arc::from(sql_shape(text)));
            // Some tools put the comment after the final semicolon.
            let commented = if is_only_one { sql } else { text };
            Arc::new(Statement {
                sql: text.to_owned(),
                fingerprint: if unbounded_select {
                    fingerprint(&tokens)
                } else {
                    String::new()
                },
                unbounded_select,
                origin: (unbounded_select || loop_shape.is_some()).then(|| split_comments(commented)?.1).flatten(),
                loop_shape,
                ddl: classify_ddl(&tokens).or_else(|| {
                    sets_path_by_function(text, &tokens).then(|| Effect::SearchPath(None).into())
                }),
                locks: classify_locks(&tokens),
            })
        })
        .collect()
}

fn fingerprint(tokens: &[Token]) -> String {
    let mut out = String::new();
    for t in tokens {
        match t {
            Token::Word(w) => out.push_str(w),
            Token::Quoted(q) => {
                out.push('"');
                out.push_str(q);
            }
            // `IN (1, 2, 3)` and `IN (1)` are the same query.
            Token::Value if out.ends_with("? , ") => {
                out.truncate(out.len() - 2);
                continue;
            }
            Token::Value => out.push('?'),
            Token::Punct(p) => out.push(*p),
        }
        out.push(' ');
    }
    out
}

// -------------------------------------------------------------------------------------------
// Wire tracking
// -------------------------------------------------------------------------------------------

/// Reassembles tagged frames from arbitrary byte chunks. Payloads the caller does not want (above
/// all `DataRow` contents) are skipped without being buffered.
#[derive(Default)]
struct FrameReader {
    partial: BytesMut,
    skip: usize,
}

impl FrameReader {
    fn feed(&mut self, mut chunk: &[u8], wanted: fn(u8) -> bool, mut on: impl FnMut(u8, Bytes)) {
        while !chunk.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(chunk.len());
                chunk = &chunk[n..];
                self.skip -= n;
                continue;
            }
            let need = if self.partial.len() < 5 {
                5
            } else {
                1 + frame_len(&self.partial)
            };
            let n = need.saturating_sub(self.partial.len()).min(chunk.len());
            self.partial.extend_from_slice(&chunk[..n]);
            chunk = &chunk[n..];
            if self.partial.len() < 5 {
                continue;
            }
            let (tag, total) = (self.partial[0], 1 + frame_len(&self.partial));
            if !wanted(tag) {
                self.skip = total - self.partial.len();
                self.partial.clear();
                on(tag, Bytes::new());
            } else if self.partial.len() == total {
                let mut frame = self.partial.split().freeze();
                frame.advance(5);
                on(tag, frame);
            }
        }
    }
}

/// Length field of a frame header (it counts itself, so it is never below 4).
fn frame_len(header: &[u8]) -> usize {
    (u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize).max(4)
}

enum Pending {
    Simple(VecDeque<Arc<Statement>>),
    /// With a hash of the values it was bound to.
    Execute(Option<(Arc<Statement>, u64)>),
    Sync,
}

/// A lock that the open transaction holds until it ends.
#[derive(Debug, Clone)]
struct Lock {
    /// What the table is called by now, or `None` for the unnamed table of a dropped index.
    table: Option<TableName>,
    /// What the other sessions, which wait for it, call it.
    shown: String,
}

/// What `ROLLBACK TO SAVEPOINT` goes back to.
#[derive(Debug)]
struct Savepoint {
    name: String,
    changes: usize,
    locks: Vec<Lock>,
}

struct SafetyInspector {
    log: Arc<SafetyLog>,
    from_client: FrameReader,
    to_client: FrameReader,
    statements: HashMap<String, Arc<Statement>>,
    portals: HashMap<String, (Arc<Statement>, u64)>,
    loops: LoopTracker<Arc<Statement>>,
    pending: VecDeque<Pending>,
    rows: u64,
    /// The server announced that the current `IF [NOT] EXISTS` statement did nothing.
    skipped: bool,
    /// The server announced that a table or index of the current `... IF EXISTS` statement does not
    /// exist. With several names, it is not known which, so no lock is claimed.
    absent: bool,
    /// `ACCESS EXCLUSIVE` locks of the open transaction on tables from before the run.
    locks: Vec<Lock>,
    /// Tables created in the open transaction: no other session can see or wait on them.
    new_tables: Vec<TableName>,
    temp_tables: Vec<TableName>,
    /// Schema changes of the open transaction: they count for the run once it commits.
    changes: Vec<Change>,
    savepoints: Vec<Savepoint>,
    /// Committed by this connection.
    relations: RunRelations,
    /// Schema that unqualified names refer to, or `None` when that is not known.
    search_path: Option<String>,
    path_changed: bool,
    /// A statement failed since the last synchronization point.
    failed: bool,
}

impl SafetyInspector {
    fn new(log: Arc<SafetyLog>) -> Self {
        Self {
            log,
            from_client: FrameReader::default(),
            to_client: FrameReader::default(),
            statements: HashMap::new(),
            portals: HashMap::new(),
            loops: LoopTracker::default(),
            pending: VecDeque::new(),
            rows: 0,
            skipped: false,
            absent: false,
            locks: Vec::new(),
            new_tables: Vec::new(),
            temp_tables: Vec::new(),
            changes: Vec::new(),
            savepoints: Vec::new(),
            relations: RunRelations::default(),
            search_path: Some(DEFAULT_SCHEMA.to_owned()),
            path_changed: false,
            failed: false,
        }
    }

    fn commit(&mut self) {
        let changes = std::mem::take(&mut self.changes);
        if !changes.is_empty() {
            for change in &changes {
                self.relations.apply(change);
            }
            self.log.publish(&changes);
        }
        self.savepoints.clear();
        self.locks.clear();
        self.path_changed = false;
    }

    fn end_loops(&mut self) {
        let log = &self.log;
        self.loops.end_all(|stmt, executions| log.record_loop(&stmt, executions));
    }

    fn roll_back(&mut self) {
        self.end_loops();
        self.changes.clear();
        self.savepoints.clear();
        self.locks.clear();
        if std::mem::take(&mut self.path_changed) {
            self.search_path = None;
        }
    }

    fn resolve(&self, name: &TableName) -> Option<TableName> {
        let schema = name.schema.as_ref().or(self.search_path.as_ref())?;
        Some(TableName {
            schema: Some(schema.clone()),
            name: name.name.clone(),
        })
    }

    /// Whether every one of `names` was created during this run.
    fn created_in_run(&self, names: &[TableName]) -> bool {
        let mut relations = self
            .log
            .shared_relations()
            .unwrap_or_else(|| self.relations.clone());
        for change in &self.changes {
            relations.apply(change);
        }
        !names.is_empty()
            && names
                .iter()
                .all(|n| self.resolve(n).is_some_and(|n| relations.created.contains(&n)))
    }

    /// Whether no deployed application can be using this table yet.
    fn is_new(&self, table: &TableName) -> bool {
        self.new_tables
            .iter()
            .chain(&self.temp_tables)
            .any(|n| n.same_as(table))
            || self.created_in_run(std::slice::from_ref(table))
    }

    /// Remembers what a finished statement keeps locked for the rest of the transaction.
    fn hold(&mut self, locks: &ExclusiveLocks) {
        if self.absent {
            return;
        }
        for table in &locks.tables {
            let name = self.resolve(table).unwrap_or_else(|| table.clone());
            if !self.is_new(table) && !self.locks.iter().any(|l| l.table.as_ref() == Some(&name)) {
                self.locks.push(Lock {
                    table: Some(name),
                    shown: table.display(),
                });
            }
        }
        for index in &locks.tables_of_indexes {
            if !self.created_in_run(std::slice::from_ref(index)) {
                self.locks.push(Lock {
                    table: None,
                    shown: format!("the table of index {}", index.display()),
                });
            }
        }
    }

    /// What is still locked while `rule` runs on `table`.
    fn held_during(&self, rule: DdlRule, table: Option<&TableName>) -> HeldLocks {
        let mut held = HeldLocks::default();
        if rule != DdlRule::CreateIndexWithoutConcurrently {
            return held;
        }
        let table = table.map(|t| self.resolve(t).unwrap_or_else(|| t.clone()));
        for lock in &self.locks {
            let is_same = matches!((&lock.table, &table), (Some(a), Some(b)) if a.same_as(b));
            if is_same && held.same.is_none() {
                held.same = Some(lock.shown.clone());
            } else {
                held.others.push(lock.shown.clone());
            }
        }
        held
    }

    fn apply_effect(&mut self, ddl: &Ddl) {
        let Some(effect) = &ddl.effect else {
            return;
        };
        let table = ddl.table.as_ref().and_then(|t| self.resolve(t));
        // An index, or a renamed relation, stays in the schema of its table.
        let beside = |table: &TableName, name: &String| TableName {
            schema: table.schema.clone(),
            name: name.clone(),
        };
        match effect {
            Effect::CreateTable(name) => {
                self.new_tables.push(name.clone());
                self.changes.extend(self.resolve(name).map(Change::Create));
            }
            Effect::CreateTempTable(name) => self.temp_tables.push(name.clone()),
            Effect::CreateIndex(name) => self.changes.extend(table.map(|table| {
                Change::CreateIndex {
                    index: beside(&table, name),
                    table,
                }
            })),
            Effect::Drop(names) => {
                let dropped: Vec<Change> = names
                    .iter()
                    .filter_map(|n| self.resolve(n))
                    .map(Change::Drop)
                    .collect();
                self.changes.extend(dropped);
            }
            Effect::RenameTo(name) => {
                let Some(from) = table.or_else(|| ddl.table.clone()) else {
                    return;
                };
                let to = beside(&from, name);
                for lock in &mut self.locks {
                    if lock.table.as_ref() == Some(&from) {
                        lock.table = Some(to.clone());
                    }
                }
                if from.schema.is_some() {
                    self.changes.push(Change::Rename { from, to });
                }
            }
            Effect::CreateDatabase => self.log.database_created(),
            Effect::Savepoint(name) => self.savepoints.push(Savepoint {
                name: name.clone(),
                changes: self.changes.len(),
                locks: self.locks.clone(),
            }),
            Effect::Release(name) => {
                if let Some(at) = self.savepoints.iter().rposition(|s| s.name == *name) {
                    self.savepoints.truncate(at);
                }
            }
            Effect::RollbackTo(name) => {
                if let Some(at) = self.savepoints.iter().rposition(|s| s.name == *name) {
                    self.changes.truncate(self.savepoints[at].changes);
                    // PostgreSQL releases the locks that were taken after the savepoint.
                    self.locks.clone_from(&self.savepoints[at].locks);
                    self.savepoints.truncate(at + 1);
                }
            }
            Effect::SearchPath(schema) => {
                self.search_path = schema.clone();
                self.path_changed = true;
            }
        }
    }

    fn client_frame(&mut self, tag: u8, payload: Bytes) {
        let Ok(msg) = FrontendMsg::parse(&RawFrame { tag, payload }) else {
            return;
        };
        match msg {
            FrontendMsg::Query { sql } => {
                self.pending.push_back(Pending::Simple(classify(&sql, self.log.policy.find_loops).into()));
            }
            FrontendMsg::Parse {
                stmt_name, query, ..
            } => match classify(&query, self.log.policy.find_loops).into_iter().next() {
                Some(stmt) => {
                    self.statements.insert(stmt_name, stmt);
                }
                None => {
                    self.statements.remove(&stmt_name);
                }
            },
            FrontendMsg::Bind {
                portal_name,
                stmt_name,
                params,
                ..
            } => match self.statements.get(&stmt_name) {
                Some(stmt) => {
                    let values = if stmt.loop_shape.is_some() { hash_values(&stmt.sql, &params) } else { 0 };
                    self.portals.insert(portal_name, (stmt.clone(), values));
                }
                None => {
                    self.portals.remove(&portal_name);
                }
            },
            FrontendMsg::Execute {
                portal_name,
                max_rows,
            } => {
                let stmt = self.portals.get(&portal_name).cloned();
                // A client-side row cap (cursor paging) bounds the result like a LIMIT does.
                let paged = max_rows > 0 && stmt.as_ref().is_some_and(|(s, _)| s.unbounded_select);
                self.pending
                    .push_back(Pending::Execute(stmt.filter(|_| !paged)));
            }
            FrontendMsg::Close { kind: b'S', name } => {
                self.statements.remove(&name);
            }
            FrontendMsg::Close { name, .. } => {
                self.portals.remove(&name);
            }
            FrontendMsg::Sync | FrontendMsg::Other { tag: b'F' } => {
                self.pending.push_back(Pending::Sync);
            }
            _ => {}
        }
    }

    fn server_frame(&mut self, tag: u8, payload: &Bytes) {
        match tag {
            b'D' => self.rows += 1,
            // CommandComplete, EmptyQueryResponse, PortalSuspended: one statement is finished.
            b'C' | b'I' | b's' => {
                let done = match self.pending.front_mut() {
                    Some(Pending::Simple(stmts)) => stmts.pop_front().map(|s| {
                        let values = if s.loop_shape.is_some() { hash_values(&s.sql, &[]) } else { 0 };
                        (s, values)
                    }),
                    Some(Pending::Execute(_)) => match self.pending.pop_front() {
                        Some(Pending::Execute(stmt)) => stmt,
                        _ => None,
                    },
                    _ => None,
                };
                let rolls_back_to_savepoint = done
                    .as_ref()
                    .and_then(|(s, _)| s.ddl.as_ref())
                    .is_some_and(|d| matches!(d.effect, Some(Effect::RollbackTo(_))));
                if let Some((stmt, values)) = done {
                    // A cursor that is read in parts answers `PortalSuspended` for each.
                    if tag == b'C' {
                        self.follow_loops(&stmt, values);
                    }
                    self.completed(&stmt);
                }
                // The server's answer, not the statement: `COMMIT` of a failed transaction
                // reports `ROLLBACK`.
                match payload.as_ref() {
                    b"COMMIT\0" => self.commit(),
                    b"ROLLBACK\0" if !rolls_back_to_savepoint => self.roll_back(),
                    _ => {}
                }
                self.rows = 0;
                self.skipped = false;
                self.absent = false;
            }
            b'N' => {
                // duplicate_table (also used for indexes), undefined_object, undefined_table
                self.skipped |= parse_error_sqlstate(payload)
                    .is_some_and(|s| matches!(&s, b"42P07" | b"42704" | b"42P01"));
                // These have the code of any notice. Unlike the text, the name of the C function
                // is not translated.
                self.absent |= matches!(
                    parse_error_field(payload, b'R'),
                    Some(b"DropErrorMsgNonExistent" | b"ProcessUtilitySlow")
                );
            }
            b'E' => {
                // Nothing after a failed statement runs until the next synchronization point.
                while matches!(self.pending.front(), Some(Pending::Execute(_))) {
                    self.pending.pop_front();
                }
                if let Some(Pending::Simple(stmts)) = self.pending.front_mut() {
                    stmts.clear();
                }
                self.failed = true;
                self.rows = 0;
                self.skipped = false;
                self.absent = false;
            }
            b'Z' => {
                while let Some(p) = self.pending.pop_front() {
                    if !matches!(p, Pending::Execute(_)) {
                        break;
                    }
                }
                if payload.first() == Some(&b'I') {
                    self.new_tables.clear();
                    // Outside a transaction block, an error undoes the whole message.
                    if self.failed {
                        self.roll_back();
                    } else {
                        self.commit();
                    }
                }
                self.failed = false;
                self.rows = 0;
            }
            _ => {}
        }
    }

    fn follow_loops(&mut self, stmt: &Arc<Statement>, values: u64) {
        if let Some(shape) = &stmt.loop_shape {
            let log = &self.log;
            self.loops.add(shape, stmt.clone(), values, Instant::now(), |stmt, executions| {
                log.record_loop(&stmt, executions);
            });
        } else if matches!(&stmt.ddl, Some(ddl) if !matches!(ddl.effect, Some(Effect::Savepoint(_) | Effect::Release(_)))) {
            self.end_loops();
        }
    }

    fn completed(&mut self, stmt: &Statement) {
        let policy = self.log.policy;
        if stmt.unbounded_select
            && policy.max_unbounded_rows > 0
            && self.rows >= policy.max_unbounded_rows
        {
            self.log.record_select(stmt, self.rows);
        }
        if !policy.block_unsafe_ddl {
            return;
        }
        let Some(ddl) = &stmt.ddl else {
            self.hold(&stmt.locks);
            return;
        };
        if ddl.skippable && self.skipped {
            // `DROP ... IF EXISTS a, b` may still have dropped one of them.
            if matches!(&ddl.effect, Some(Effect::Drop(names)) if names.len() > 1) {
                self.apply_effect(ddl);
            }
            return;
        }
        if !ddl.rules.is_empty() {
            let new = match (&ddl.table, &ddl.effect) {
                (Some(table), _) => self.is_new(table),
                (None, Some(Effect::Drop(indexes))) => self.created_in_run(indexes),
                _ => false,
            };
            for &rule in &ddl.rules {
                if new {
                    self.log.record_ddl_on_new_table();
                } else {
                    let held = self.held_during(rule, ddl.table.as_ref());
                    self.log.record_ddl(rule, ddl.table.as_ref(), &stmt.sql, &held);
                }
            }
        }
        // Before the effect: afterwards, a dropped or renamed table has another meaning.
        self.hold(&stmt.locks);
        self.apply_effect(ddl);
    }
}

/// Runs of one query with the same values have the same hash.
fn hash_values(sql: &str, params: &[Option<Bytes>]) -> u64 {
    let mut hasher = DefaultHasher::new();
    (sql, params).hash(&mut hasher);
    hasher.finish()
}

/// The client may leave in the middle of a loop.
impl Drop for SafetyInspector {
    fn drop(&mut self) {
        self.end_loops();
    }
}

impl WireObserver for SafetyInspector {
    fn on_read(&mut self, bytes: &[u8]) {
        let mut reader = std::mem::take(&mut self.from_client);
        reader.feed(
            bytes,
            |tag| matches!(tag, b'Q' | b'P' | b'B' | b'E' | b'C' | b'S' | b'F'),
            |tag, payload| self.client_frame(tag, payload),
        );
        self.from_client = reader;
    }

    fn on_write(&mut self, bytes: &[u8]) {
        let mut reader = std::mem::take(&mut self.to_client);
        reader.feed(
            bytes,
            |tag| matches!(tag, b'N' | b'Z' | b'C'),
            |tag, payload| self.server_frame(tag, &payload),
        );
        self.to_client = reader;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DdlRule::*;
    use bytes::BufMut;

    fn unbounded(sql: &str) -> bool {
        let stmts = classify(sql, true);
        assert_eq!(stmts.len(), 1, "{sql}");
        stmts[0].unbounded_select
    }

    fn rules(sql: &str) -> Vec<DdlRule> {
        classify(sql, true)
            .iter()
            .filter_map(|s| s.ddl.as_ref())
            .flat_map(|d| d.rules.clone())
            .collect()
    }

    #[test]
    fn unbounded_selects_are_recognised() {
        for sql in [
            "SELECT * FROM users",
            "select id from users where org_id = $1 order by id",
            "WITH a AS (SELECT 1) SELECT * FROM users, a",
            // A limit that does not apply to the outer result.
            "SELECT * FROM users WHERE id IN (SELECT user_id FROM orders LIMIT 5)",
            "WITH a AS (SELECT * FROM t LIMIT 5) SELECT * FROM users JOIN a USING (id)",
            "SELECT * FROM users LIMIT ALL",
            // The word appears, but not as a clause.
            "SELECT 'no limit 5' FROM users",
            "SELECT \"limit\" FROM users -- LIMIT 5",
            "SELECT /* fetch first */ * FROM users",
            "SELECT $q$ limit 5 $q$ FROM users",
            "(SELECT * FROM a) UNION ALL (SELECT * FROM b)",
        ] {
            assert!(unbounded(sql), "{sql}");
        }
    }

    #[test]
    fn bounded_catalog_and_non_select_statements_are_ignored() {
        for sql in [
            "SELECT * FROM users LIMIT 100",
            "SELECT * FROM users LIMIT $1 OFFSET $2",
            "SELECT * FROM users ORDER BY id FETCH FIRST 10 ROWS ONLY",
            "SELECT * FROM users OFFSET 5 FETCH NEXT ROW ONLY",
            "(SELECT * FROM a LIMIT 5) UNION (SELECT * FROM b LIMIT 5)",
            "SELECT c.relname FROM pg_catalog.pg_class c",
            "SELECT * FROM \"information_schema\".\"columns\"",
            "SELECT t.oid FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace",
            "SELECT attname FROM pg_attribute",
            "SELECT \"django_migrations\".\"id\" FROM \"django_migrations\"",
            "INSERT INTO t SELECT * FROM users RETURNING id",
            "WITH d AS (SELECT 1) DELETE FROM users RETURNING id",
            "DECLARE c CURSOR FOR SELECT * FROM users",
            "COPY users TO STDOUT",
            "EXPLAIN SELECT * FROM users",
        ] {
            assert!(!unbounded(sql), "{sql}");
        }
    }

    #[test]
    fn unsafe_ddl_is_recognised() {
        for (sql, want) in [
            ("CREATE INDEX i ON t (a)", CreateIndexWithoutConcurrently),
            (
                "create unique index if not exists i on only public.t using btree (a)",
                CreateIndexWithoutConcurrently,
            ),
            ("CREATE INDEX ON t (a)", CreateIndexWithoutConcurrently),
            ("DROP INDEX IF EXISTS i", DropIndexWithoutConcurrently),
            (
                "ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES u (id)",
                ForeignKeyWithoutNotValid,
            ),
            (
                "ALTER TABLE t ADD FOREIGN KEY (a) REFERENCES u",
                ForeignKeyWithoutNotValid,
            ),
            (
                "ALTER TABLE ONLY \"t\" ADD CONSTRAINT \"c\" CHECK (a > 0)",
                CheckWithoutNotValid,
            ),
            ("ALTER TABLE t ALTER COLUMN a TYPE bigint", AlterColumnType),
            (
                "ALTER TABLE t ALTER a SET DATA TYPE bigint USING a::bigint",
                AlterColumnType,
            ),
            // The risky action is not the first one.
            (
                "ALTER TABLE t ADD COLUMN b numeric(10, 2), ALTER COLUMN a TYPE text",
                AlterColumnType,
            ),
        ] {
            assert_eq!(rules(sql), vec![want], "{sql}");
        }
        assert_eq!(rules("DROP INDEX a; CREATE INDEX b ON t (c);").len(), 2);
    }

    #[test]
    fn safe_ddl_is_ignored() {
        for sql in [
            "CREATE INDEX CONCURRENTLY i ON t (a)",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS i ON t (a)",
            "DROP INDEX CONCURRENTLY IF EXISTS i",
            "ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES u (id) NOT VALID",
            "ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0) NOT VALID",
            "ALTER TABLE t VALIDATE CONSTRAINT fk",
            "ALTER TABLE t ADD COLUMN type text",
            "ALTER TABLE t ALTER COLUMN type SET DEFAULT 'x'",
            "ALTER TABLE t ALTER COLUMN a DROP NOT NULL",
            "SELECT 'CREATE INDEX i ON t (a)'",
            "-- CREATE INDEX i ON t (a)\nSELECT 1",
        ] {
            assert_eq!(rules(sql), vec![], "{sql}");
        }
    }

    #[test]
    fn malformed_sql_never_panics() {
        for sql in [
            "", ";", "'", "\"", "$", "$$", "$a$ x", "/*", "/* /* */", "E'\\", "CREATE INDEX",
            "ALTER TABLE", "ALTER TABLE t ADD", "ALTER TABLE t ALTER", "é'ü", "SELECT 1 LIMIT",
            "CREATE INDEX i ON", "CREATE TABLE a.", "CREATE INDEX", "DROP INDEX", "DROP TABLE a,",
            "ALTER TABLE t RENAME TO", "ALTER INDEX", "SET search_path", "SET search_path TO", "SAVEPOINT",
            "ROLLBACK TO", "CREATE INDEX ( ON t", "(", ")))", "--",
        ] {
            let _ = classify(sql, true);
        }
    }

    // --- wire level ---------------------------------------------------------------------------

    fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.put_u8(tag);
        b.put_i32(4 + payload.len() as i32);
        b.put_slice(payload);
        b
    }

    struct Wire {
        log: Arc<SafetyLog>,
        tap: Box<dyn WireObserver>,
        chunk: usize,
    }

    impl Wire {
        fn new(max_unbounded_rows: u64, block_unsafe_ddl: bool, chunk: usize) -> Self {
            let log = SafetyLog::new(SafetyPolicy {
                max_unbounded_rows,
                block_unsafe_ddl,
                find_loops: true,
                redact_literals: false,
            });
            let tap = log.observer().expect("a check is enabled");
            Self { log, tap, chunk }
        }

        fn client(&mut self, tag: u8, payload: &[u8]) {
            for c in frame(tag, payload).chunks(self.chunk) {
                self.tap.on_read(c);
            }
        }

        fn server(&mut self, tag: u8, payload: &[u8]) {
            for c in frame(tag, payload).chunks(self.chunk) {
                self.tap.on_write(c);
            }
        }

        fn rows(&mut self, n: usize) {
            for _ in 0..n {
                self.server(b'D', b"\0\x01\0\0\0\x01x");
            }
        }

        /// One simple-protocol query of a single statement, answered with `rows` rows.
        fn query(&mut self, sql: &str, rows: usize, status: u8) {
            self.client(b'Q', format!("{sql}\0").as_bytes());
            self.server(b'T', b"\0\0");
            self.rows(rows);
            let tag = match sql.split(' ').next() {
                Some(end @ ("COMMIT" | "ROLLBACK")) => end,
                _ => "OK",
            };
            self.server(b'C', format!("{tag}\0").as_bytes());
            self.server(b'Z', &[status]);
        }

        /// Statements outside a transaction block, each in its own message.
        fn migrate(&mut self, statements: &[&str]) {
            for sql in statements {
                self.query(sql, 0, b'I');
            }
        }

        /// Another connection of the same gate run.
        fn connect(&self) -> Self {
            let tap = self.log.observer().expect("a check is enabled");
            Self {
                log: self.log.clone(),
                tap,
                chunk: self.chunk,
            }
        }

        fn exempt(&self) -> u64 {
            self.log.findings().ddl_on_new_tables
        }

        fn execute(&mut self, max_rows: i32) {
            self.client(b'B', b"\0s1\0\0\0\0\0\0\0");
            self.client(b'E', &[&b"\0"[..], &max_rows.to_be_bytes()].concat());
            self.client(b'S', b"");
        }

        fn ddl(&self) -> Vec<DdlRule> {
            self.log.findings().unsafe_ddl.iter().map(|d| d.rule).collect()
        }
    }

    #[test]
    fn counts_rows_per_statement_in_any_chunking() {
        for chunk in [1, 3, 7, 4096] {
            let mut w = Wire::new(10, false, chunk);
            w.query("SELECT * FROM a WHERE x = 1", 9, b'I');
            w.query("SELECT * FROM a LIMIT 50", 50, b'I');
            w.query("SELECT relname FROM pg_class", 50, b'I');
            assert!(w.log.findings().unbounded_selects.is_empty(), "chunk={chunk}");

            w.query("SELECT * FROM a WHERE x = 1", 10, b'I');
            w.query("SELECT * FROM a WHERE x = 2", 25, b'I');
            let found = w.log.findings().unbounded_selects;
            assert_eq!(found.len(), 1, "same query, different value: {found:?}");
            assert_eq!((found[0].max_rows, found[0].executions), (25, 2));
            assert_eq!(found[0].sql, "SELECT * FROM a WHERE x = 1");
        }
    }

    #[test]
    fn extended_protocol_pipelines_errors_and_paging() {
        let mut w = Wire::new(10, false, 5);
        w.client(b'P', b"s1\0SELECT * FROM big WHERE a = $1\0\0\0");
        w.client(b'P', b"s2\0SELECT 1\0\0\0");

        // Paged by the client (`Execute` with a row cap): bounded, like a cursor.
        w.execute(20);
        w.server(b'2', b"");
        w.rows(20);
        w.server(b's', b"");
        w.server(b'Z', b"T");
        // Fails half way: not a completed result.
        w.execute(0);
        w.rows(15);
        w.server(b'E', b"SERROR\0C57014\0\0");
        w.server(b'Z', b"I");
        assert!(w.log.findings().unbounded_selects.is_empty());

        // Two pipelined turns: rows go to the statement that produced them.
        w.execute(0);
        w.execute(0);
        w.rows(3);
        w.server(b'C', b"SELECT 3\0");
        w.server(b'Z', b"I");
        w.rows(12);
        w.server(b'C', b"SELECT 12\0");
        w.server(b'Z', b"I");
        let found = w.log.findings().unbounded_selects;
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].max_rows, found[0].executions), (12, 1));
    }

    #[test]
    fn multi_statement_queries_and_copy_are_attributed_correctly() {
        let mut w = Wire::new(5, false, 4096);
        w.client(b'Q', b"SELECT * FROM a LIMIT 9; SELECT * FROM b\0");
        w.rows(9);
        w.server(b'C', b"SELECT 9\0");
        w.rows(6);
        w.server(b'C', b"SELECT 6\0");
        w.server(b'Z', b"I");
        let found = w.log.findings().unbounded_selects;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].sql, "SELECT * FROM b");

        w.client(b'Q', b"COPY a TO STDOUT\0");
        w.server(b'H', b"\0\0\0");
        for _ in 0..50 {
            w.server(b'd', b"row\n");
        }
        w.server(b'c', b"");
        w.server(b'C', b"COPY 50\0");
        w.server(b'Z', b"I");
        assert_eq!(w.log.findings().unbounded_selects.len(), 1);
    }

    #[test]
    fn index_on_a_table_created_in_the_same_transaction_is_safe() {
        let mut w = Wire::new(0, true, 4096);
        w.query("BEGIN", 0, b'T');
        w.query("CREATE TABLE \"public\".\"n\" (id int)", 0, b'T');
        w.query("CREATE INDEX i ON \"n\" (id)", 0, b'T');
        w.query("ALTER TABLE n ADD CONSTRAINT c CHECK (id > 0)", 0, b'T');
        assert_eq!(w.ddl(), vec![]);
        assert_eq!(w.log.findings().ddl_on_new_tables, 2);
        // An existing table in the same transaction is still flagged.
        w.query("CREATE INDEX j ON old (id)", 0, b'T');
        assert_eq!(w.ddl(), vec![CreateIndexWithoutConcurrently]);
        w.query("COMMIT", 0, b'I');
        let last = w.log.findings().unsafe_ddl.pop().unwrap();
        assert_eq!(last.sql, "CREATE INDEX j ON old (id)");
        assert_eq!(last.table.as_deref(), Some("old"));
        assert!(last.lock_risk.contains("SHARE lock"));
    }

    const FK: &str = "ALTER TABLE n ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES old (id)";

    #[test]
    fn table_created_by_an_earlier_migration_of_the_run_is_exempt() {
        // Migration 1 commits, then migration 2 changes its table: same connection or a new one.
        for reconnect in [false, true] {
            for chunk in [1, 4096] {
                let mut one = Wire::new(0, true, chunk);
                one.query("BEGIN", 0, b'T');
                one.query("CREATE TABLE \"n\" (id int, a int)", 0, b'T');
                one.query("CREATE INDEX ia ON n (a)", 0, b'T');
                one.query("COMMIT", 0, b'I');
                let mut two = if reconnect { one.connect() } else { one };
                two.migrate(&[
                    "CREATE INDEX i ON \"public\".\"n\" (id)",
                    FK,
                    "ALTER TABLE n ADD CONSTRAINT c CHECK (a > 0)",
                    "ALTER TABLE n ALTER COLUMN a TYPE bigint",
                    "DROP INDEX ia",
                ]);
                assert_eq!(two.ddl(), vec![], "reconnect={reconnect}");
                assert_eq!(two.exempt(), 6);
            }
        }
    }

    #[test]
    fn table_from_before_the_run_is_always_flagged() {
        let mut w = Wire::new(0, true, 4096);
        w.migrate(&[
            "CREATE TABLE n (id int, a int)",
            "CREATE INDEX i ON old (id)",
            "ALTER TABLE old ADD FOREIGN KEY (a) REFERENCES n (id)",
            "ALTER TABLE old ALTER COLUMN a TYPE bigint",
            "DROP INDEX old_idx",
            // One of the two is from before.
            "CREATE INDEX i2 ON n (id)",
            "DROP INDEX i2, old_idx2",
            // Same name in another schema.
            "CREATE TABLE tenant.old (id int)",
            "CREATE INDEX i3 ON old (id)",
        ]);
        assert_eq!(w.ddl().len(), 6, "{:?}", w.log.findings().unsafe_ddl);
        assert_eq!(w.exempt(), 1);
    }

    #[test]
    fn new_table_that_takes_over_a_live_name_is_flagged() {
        let index = "CREATE INDEX i ON live (id)";
        for swap in [
            &["CREATE TABLE n (id int)", "DROP TABLE live", "ALTER TABLE n RENAME TO live"][..],
            &["CREATE TABLE n (id int)", "ALTER TABLE live RENAME TO old", "ALTER TABLE n RENAME TO live"],
            &["DROP TABLE IF EXISTS live CASCADE", "CREATE TABLE live (id int)"],
            // The new table moved away, and an old one took its name.
            &["CREATE TABLE live (id int)", "ALTER TABLE live RENAME TO n", "ALTER TABLE old RENAME TO live"],
            &["CREATE TABLE live (id int)", "DROP TABLE live", "ALTER TABLE old RENAME TO live"],
        ] {
            let mut w = Wire::new(0, true, 4096);
            w.migrate(swap);
            w.migrate(&[index]);
            assert_eq!(w.ddl(), vec![CreateIndexWithoutConcurrently], "{swap:?}");
        }
        // Renaming or recreating a table of this run keeps it exempt.
        let mut w = Wire::new(0, true, 4096);
        w.migrate(&[
            "CREATE TABLE n (id int)",
            "ALTER TABLE n RENAME COLUMN id TO live",
            "ALTER TABLE n RENAME TO live",
            index,
            "ALTER INDEX i RENAME TO j",
            "DROP INDEX j",
            "DROP TABLE live",
            "CREATE TABLE live (id int)",
            index,
        ]);
        assert_eq!((w.ddl(), w.exempt()), (vec![], 3));
    }

    #[test]
    fn rolled_back_tables_do_not_count_as_new() {
        let index = "CREATE INDEX i ON n (id)";
        let swapped = "ALTER TABLE old RENAME TO n";
        let flagged = |w: &mut Wire, case: &str| {
            w.migrate(&[index]);
            assert_eq!(w.ddl(), vec![CreateIndexWithoutConcurrently], "{case}");
        };

        let mut w = Wire::new(0, true, 4096);
        w.query("BEGIN", 0, b'T');
        w.query("DROP TABLE n", 0, b'T');
        w.query("CREATE TABLE n (id int)", 0, b'T');
        w.query("ROLLBACK", 0, b'I');
        flagged(&mut w, "ROLLBACK");

        // `COMMIT` after an error rolls back, and the server says so.
        let mut w = Wire::new(0, true, 4096);
        w.query("BEGIN", 0, b'T');
        w.query("CREATE TABLE n (id int)", 0, b'T');
        w.client(b'Q', b"SELECT 1/0\0");
        w.server(b'E', b"SERROR\0C22012\0\0");
        w.server(b'Z', b"E");
        w.client(b'Q', b"COMMIT\0");
        w.server(b'C', b"ROLLBACK\0");
        w.server(b'Z', b"I");
        flagged(&mut w, "failed transaction");

        // An error undoes the whole multi-statement message.
        let mut w = Wire::new(0, true, 4096);
        w.client(b'Q', b"CREATE TABLE n (id int); SELECT 1/0\0");
        w.server(b'C', b"CREATE TABLE\0");
        w.server(b'E', b"SERROR\0C22012\0\0");
        w.server(b'Z', b"I");
        flagged(&mut w, "implicit transaction");

        // Rolled back to a savepoint: `a` stays, `n` goes.
        let mut w = Wire::new(0, true, 4096);
        for sql in [
            "BEGIN",
            "CREATE TABLE a (id int)",
            "SAVEPOINT \"s1\"",
            "CREATE TABLE n (id int)",
            "ROLLBACK TO SAVEPOINT \"s1\"",
        ] {
            w.query(sql, 0, b'T');
        }
        w.query("COMMIT", 0, b'I');
        w.migrate(&["CREATE INDEX ia ON a (id)", swapped]);
        assert_eq!((w.ddl(), w.exempt()), (vec![], 1));
        flagged(&mut w, "savepoint");
    }

    #[test]
    fn unqualified_names_follow_the_search_path() {
        let index = "CREATE INDEX i ON n (id)";
        for (path, exempt) in [
            ("SET search_path TO tenant, public", true),
            ("SET SESSION search_path = \"$user\", \"tenant\"", true),
            ("SET search_path TO DEFAULT", false),
            ("RESET ALL", false),
            // Unknown: stay strict.
            ("SET search_path = 'tenant'", false),
            ("SET LOCAL search_path TO tenant", false),
            ("SELECT set_config('search_path', 'tenant', false)", false),
        ] {
            let mut w = Wire::new(0, true, 4096);
            w.migrate(&["CREATE TABLE tenant.n (id int)", path, index]);
            assert_eq!(w.exempt() == 1, exempt, "{path}");
            assert_eq!(w.ddl().is_empty(), exempt, "{path}");
        }
        let mut w = Wire::new(0, true, 4096);
        w.migrate(&["CREATE TABLE n (id int)", "SELECT set_config('app.user', '1', false)", index]);
        assert_eq!((w.ddl(), w.exempt()), (vec![], 1));
    }

    #[test]
    fn tables_of_another_database_are_not_confused() {
        // Prisma replays every migration in a shadow database, then migrates the real one.
        let mut admin = Wire::new(0, true, 4096);
        admin.migrate(&["CREATE DATABASE shadow"]);
        let mut shadow = admin.connect();
        shadow.migrate(&["CREATE TABLE n (id int)", "CREATE INDEX i ON n (id)"]);
        assert_eq!((shadow.ddl(), shadow.exempt()), (vec![], 1));
        let mut real = admin.connect();
        real.migrate(&["CREATE INDEX i ON n (id)"]);
        assert_eq!(real.ddl(), vec![CreateIndexWithoutConcurrently]);
    }

    /// Runs the statements in one transaction and returns the risk of the last finding.
    fn risk_in_transaction(w: &mut Wire, statements: &[&str]) -> String {
        w.query("BEGIN", 0, b'T');
        for sql in statements {
            w.query(sql, 0, b'T');
        }
        w.query("COMMIT", 0, b'I');
        w.log.findings().unsafe_ddl.pop().map(|d| d.lock_risk).unwrap_or_default()
    }

    const INDEX_T: &str = "CREATE INDEX i ON t (a)";
    const ADD_COLUMN: &str = "ALTER TABLE t ADD COLUMN b int";

    fn only_blocks_writes(risk: &str) -> bool {
        risk == CreateIndexWithoutConcurrently.risk() && !risk.contains("reads")
    }

    #[test]
    fn index_alone_blocks_only_writes() {
        let mut w = Wire::new(0, true, 4096);
        w.migrate(&[INDEX_T]);
        assert!(only_blocks_writes(&w.log.findings().unsafe_ddl[0].lock_risk));
        let mut w = Wire::new(0, true, 4096);
        assert!(only_blocks_writes(&risk_in_transaction(&mut w, &[INDEX_T])));
    }

    #[test]
    fn index_after_alter_table_in_the_transaction_blocks_reads_too() {
        for chunk in [1, 4096] {
            let mut w = Wire::new(0, true, chunk);
            let risk = risk_in_transaction(&mut w, &[ADD_COLUMN, INDEX_T]);
            assert_eq!(
                risk,
                "An earlier statement in this transaction took an ACCESS EXCLUSIVE lock on t, which PostgreSQL holds until COMMIT: both reads and writes on t wait during the whole index build, not only writes."
            );
            assert_eq!(w.ddl(), vec![CreateIndexWithoutConcurrently]);
        }
        // Several statements in one message are one transaction, too.
        let mut w = Wire::new(0, true, 4096);
        w.client(b'Q', format!("{ADD_COLUMN}; {INDEX_T}\0").as_bytes());
        w.server(b'C', b"ALTER TABLE\0");
        w.server(b'C', b"CREATE INDEX\0");
        w.server(b'Z', b"I");
        assert!(w.log.findings().unsafe_ddl[0].lock_risk.contains("ACCESS EXCLUSIVE lock on t,"));
    }

    #[test]
    fn index_on_another_table_names_the_locked_ones() {
        let mut w = Wire::new(0, true, 4096);
        let risk = risk_in_transaction(&mut w, &["ALTER TABLE t1 ADD COLUMN b int", "CREATE INDEX i ON t2 (a)"]);
        assert_eq!(
            risk,
            format!(
                "{} An earlier statement in this transaction also took an ACCESS EXCLUSIVE lock on t1, which PostgreSQL holds until COMMIT: both reads and writes on t1 wait during this index build.",
                CreateIndexWithoutConcurrently.risk()
            )
        );
        // Both at once, and a long list is cut.
        let mut w = Wire::new(0, true, 4096);
        let risk = risk_in_transaction(&mut w, &["ALTER TABLE t1 ADD COLUMN b int", ADD_COLUMN, INDEX_T]);
        assert!(risk.contains("lock on t,") && risk.ends_with("The same goes for t1."), "{risk}");
        let mut w = Wire::new(0, true, 4096);
        let risk = risk_in_transaction(&mut w, &["TRUNCATE a, b, c, d, e, f, g", INDEX_T]);
        assert!(risk.contains("lock on a, b, c, d, e and 2 more,"), "{risk}");
    }

    #[test]
    fn new_tables_never_count_as_locked() {
        let create = "CREATE TABLE t (id int, a int)";
        let mut w = Wire::new(0, true, 4096);
        assert_eq!(risk_in_transaction(&mut w, &[create, ADD_COLUMN, INDEX_T]), "");
        assert_eq!((w.ddl(), w.exempt()), (vec![], 1));
        // Created by an earlier transaction of the run.
        assert_eq!(risk_in_transaction(&mut w, &[ADD_COLUMN, "CREATE INDEX j ON t (b)"]), "");
        // An index on an existing table does not get a note about the new one, or a temporary one.
        for before in [&[ADD_COLUMN][..], &["CREATE TEMP TABLE x (a int)", "ALTER TABLE x ADD b int"], &["DROP INDEX j"]] {
            let mut again = w.connect();
            let index = format!("CREATE INDEX k{} ON old (a)", w.ddl().len());
            assert!(only_blocks_writes(&risk_in_transaction(&mut again, &[before, &[&index]].concat())), "{before:?}");
        }
        // A new table's index stays exempt while an existing table is locked.
        let mut w = Wire::new(0, true, 4096);
        assert_eq!(risk_in_transaction(&mut w, &["ALTER TABLE old ADD b int", create, INDEX_T]), "");
        assert_eq!(w.exempt(), 1);
    }

    #[test]
    fn locks_end_with_the_transaction() {
        let mut w = Wire::new(0, true, 4096);
        risk_in_transaction(&mut w, &[ADD_COLUMN]);
        assert!(only_blocks_writes(&risk_in_transaction(&mut w, &[INDEX_T])), "COMMIT");

        let mut w = Wire::new(0, true, 4096);
        w.migrate(&[ADD_COLUMN, INDEX_T]);
        assert!(only_blocks_writes(&w.log.findings().unsafe_ddl[0].lock_risk), "autocommit");

        let mut w = Wire::new(0, true, 4096);
        w.query("BEGIN", 0, b'T');
        w.query(ADD_COLUMN, 0, b'T');
        w.query("ROLLBACK", 0, b'I');
        assert!(only_blocks_writes(&risk_in_transaction(&mut w, &[INDEX_T])), "ROLLBACK");

        // Another connection's open transaction holds its own locks.
        let mut w = Wire::new(0, true, 4096);
        w.query("BEGIN", 0, b'T');
        w.query(ADD_COLUMN, 0, b'T');
        let mut other = w.connect();
        assert!(only_blocks_writes(&risk_in_transaction(&mut other, &[INDEX_T])), "other connection");
        // The same statement where it is worse replaces the finding, and is not counted twice.
        w.query(INDEX_T, 0, b'T');
        let found = w.log.findings();
        assert_eq!((found.unsafe_ddl.len(), found.unsafe_ddl_total), (1, 1));
        assert!(found.unsafe_ddl[0].lock_risk.contains("reads and writes"));

        // A statement that failed took nothing that outlives its transaction.
        let mut w = Wire::new(0, true, 4096);
        w.query("BEGIN", 0, b'T');
        w.query("SAVEPOINT s", 0, b'T');
        w.client(b'Q', format!("{ADD_COLUMN}\0").as_bytes());
        w.server(b'E', b"SERROR\0C42701\0\0");
        w.server(b'Z', b"E");
        w.query("ROLLBACK TO s", 0, b'T');
        w.query(INDEX_T, 0, b'T');
        assert!(only_blocks_writes(&w.log.findings().unsafe_ddl[0].lock_risk), "failed");
    }

    #[test]
    fn savepoints_release_the_locks_taken_after_them() {
        let locked = |statements: &[&str]| {
            let mut w = Wire::new(0, true, 4096);
            !only_blocks_writes(&risk_in_transaction(&mut w, statements))
        };
        assert!(!locked(&["SAVEPOINT s", ADD_COLUMN, "ROLLBACK TO SAVEPOINT s", INDEX_T]));
        assert!(locked(&[ADD_COLUMN, "SAVEPOINT s", ADD_COLUMN, "ROLLBACK TO s", INDEX_T]));
        assert!(locked(&["SAVEPOINT s", ADD_COLUMN, "RELEASE SAVEPOINT s", INDEX_T]));
        // Released, so the outer savepoint of the same name is the one to go back to.
        assert!(!locked(&["SAVEPOINT s", ADD_COLUMN, "SAVEPOINT s", "RELEASE s", "ROLLBACK TO s", INDEX_T]));
        // The rename is undone, the lock from before it stays.
        assert!(locked(&[ADD_COLUMN, "SAVEPOINT s", "ALTER TABLE t RENAME TO u", "ROLLBACK TO s", INDEX_T]));
    }

    /// What PostgreSQL 17 shows in `pg_locks` after each statement; `tests/ci_gate_lock_test.py`
    /// compares the same on a real server.
    #[test]
    fn only_access_exclusive_locks_are_followed() {
        let named = |sql: &str| {
            let mut w = Wire::new(0, true, 4096);
            let risk = risk_in_transaction(&mut w, &[sql, "CREATE INDEX i ON other (a)"]);
            let tail = risk.split_once("ACCESS EXCLUSIVE lock on ").map(|(_, rest)| rest);
            tail.and_then(|rest| rest.split_once(", which")).map(|(names, _)| names.to_owned()).unwrap_or_default()
        };
        for (sql, expected) in [
            ("ALTER TABLE ONLY public.t ADD COLUMN b int REFERENCES r", "public.t"),
            ("ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0) NOT VALID", "t"),
            ("ALTER TABLE t ALTER a SET DEFAULT 1", "t"),
            ("ALTER TABLE t ALTER COLUMN a SET NOT NULL", "t"),
            ("ALTER TABLE t VALIDATE CONSTRAINT c, ADD COLUMN b int", "t"),
            ("ALTER TABLE IF EXISTS t DROP COLUMN a", "t"),
            ("ALTER TABLE t RENAME COLUMN a TO b", "t"),
            ("ALTER TABLE p ATTACH PARTITION s.p1 FOR VALUES FROM (1) TO (9)", "s.p1"),
            ("ALTER TABLE p DETACH PARTITION p1", "p, p1"),
            ("DROP TABLE IF EXISTS t, u CASCADE", "t, u"),
            ("DROP INDEX s.t_a", "the table of index s.t_a"),
            ("TRUNCATE TABLE t RESTART IDENTITY", "t"),
            ("LOCK TABLE t", "t"),
            ("LOCK t IN ACCESS EXCLUSIVE MODE NOWAIT", "t"),
            // These let reads continue.
            ("LOCK TABLE t IN SHARE MODE", ""),
            ("ALTER TABLE t ADD CONSTRAINT f FOREIGN KEY (a) REFERENCES r NOT VALID", ""),
            ("ALTER TABLE t ADD FOREIGN KEY (a) REFERENCES r NOT VALID", ""),
            ("ALTER TABLE t VALIDATE CONSTRAINT c", ""),
            ("ALTER TABLE t ALTER COLUMN a SET STATISTICS 5", ""),
            ("ALTER TABLE t ALTER a SET (n_distinct = 5)", ""),
            ("ALTER TABLE t SET (fillfactor = 50)", ""),
            ("ALTER TABLE t RESET (fillfactor)", ""),
            ("ALTER TABLE t CLUSTER ON t_a", ""),
            ("ALTER TABLE t SET WITHOUT CLUSTER", ""),
            ("ALTER TABLE t ENABLE ALWAYS TRIGGER g", ""),
            ("ALTER INDEX t_a RENAME TO t_b", ""),
            ("UPDATE t SET a = 1", ""),
        ] {
            assert_eq!(named(sql), expected, "{sql}");
        }
    }

    #[test]
    fn a_renamed_table_stays_locked_and_a_missing_one_never_was() {
        let mut w = Wire::new(0, true, 4096);
        let risk = risk_in_transaction(&mut w, &["ALTER TABLE t RENAME TO u", "CREATE INDEX i ON u (a)"]);
        // The other sessions still know it as `t`.
        assert!(risk.contains("ACCESS EXCLUSIVE lock on t,") && risk.contains("not only writes"), "{risk}");

        for (sql, routine) in [
            ("DROP TABLE IF EXISTS gone", "DropErrorMsgNonExistent"),
            ("ALTER TABLE IF EXISTS gone ADD COLUMN b int", "ProcessUtilitySlow"),
        ] {
            let mut w = Wire::new(0, true, 4096);
            w.query("BEGIN", 0, b'T');
            w.client(b'Q', format!("{sql}\0").as_bytes());
            w.server(b'N', format!("SNOTICE\0C00000\0R{routine}\0\0").as_bytes());
            w.server(b'C', b"OK\0");
            w.server(b'Z', b"T");
            w.query(INDEX_T, 0, b'T');
            assert!(only_blocks_writes(&w.log.findings().unsafe_ddl[0].lock_risk), "{sql}");
        }
    }

    #[test]
    fn column_type_finding_does_not_promise_a_rewrite() {
        assert_eq!(rules("ALTER TABLE t ALTER COLUMN a TYPE varchar(200)"), vec![AlterColumnType]);
        assert!(AlterColumnType.risk().contains("ACCESS EXCLUSIVE"));
        assert!(AlterColumnType.risk().contains("may also rewrite"));
        assert!(AlterColumnType.fix().starts_with("If it rewrites"));
    }

    #[test]
    fn skipped_failed_and_temporary_ddl_is_not_flagged() {
        let exists = b"SNOTICE\0C42P07\0Malready exists\0\0";
        let mut w = Wire::new(0, true, 4096);
        // Nothing happened: the index was already there.
        w.client(b'Q', b"CREATE INDEX IF NOT EXISTS i ON t (a)\0");
        w.server(b'N', exists);
        w.server(b'C', b"CREATE INDEX\0");
        w.server(b'Z', b"I");
        // Rejected by the server.
        w.client(b'Q', b"CREATE INDEX i ON missing (a)\0");
        w.server(b'E', b"SERROR\0C42P01\0\0");
        w.server(b'Z', b"I");
        // Private to this session.
        w.query("CREATE TEMP TABLE tmp (a int)", 0, b'I');
        w.query("CREATE INDEX ON tmp (a)", 0, b'I');
        assert_eq!(w.ddl(), vec![]);
        // `CREATE TABLE IF NOT EXISTS` on an existing table does not make that table new.
        w.query("BEGIN", 0, b'T');
        w.client(b'Q', b"CREATE TABLE IF NOT EXISTS t (a int)\0");
        w.server(b'N', exists);
        w.server(b'C', b"CREATE TABLE\0");
        w.server(b'Z', b"T");
        w.query("CREATE INDEX i ON t (a)", 0, b'T');
        assert_eq!(w.ddl(), vec![CreateIndexWithoutConcurrently]);
    }

    #[test]
    fn findings_beyond_the_cap_are_counted_and_announced() {
        let mut w = Wire::new(1, true, 4096);
        for i in 0..MAX_FINDINGS + 7 {
            // Twice each: the total counts distinct queries, not executions.
            w.query(&format!("SELECT c{i} FROM t"), 1, b'I');
            w.query(&format!("SELECT c{i} FROM t"), 1, b'I');
            w.query(&format!("CREATE INDEX i{i} ON t (a)"), 0, b'I');
        }
        let f = w.log.findings();
        assert_eq!((f.unbounded_selects.len(), f.unbounded_selects_total), (500, 507));
        assert_eq!((f.unsafe_ddl.len(), f.unsafe_ddl_total), (500, 507));
        let notices = f.truncation_notices();
        assert_eq!(notices.len(), 2);
        assert!(notices[0].contains("507 distinct unbounded SELECTs"), "{notices:?}");
        assert!(SafetyFindings::default().truncation_notices().is_empty());
    }

    #[test]
    fn recorded_sql_is_redacted_when_asked() {
        let mut w = Wire::new(1, true, 9);
        let log = SafetyLog::new(SafetyPolicy {
            redact_literals: true,
            ..w.log.policy
        });
        w.tap = log.observer().unwrap();
        w.query("SELECT * FROM users WHERE name <> 'Müller 日本 ✅' AND id > 7", 2, b'I');
        w.query("ALTER TABLE t ADD CHECK (key <> 'sk_live_1')", 0, b'I');
        let f = log.findings();
        assert_eq!(f.unbounded_selects[0].sql, "SELECT * FROM users WHERE name <> '?' AND id > ?");
        assert_eq!(f.unsafe_ddl[0].sql, "ALTER TABLE t ADD CHECK (key <> '?')");
    }

    #[test]
    fn checks_are_independent_and_fully_optional() {
        let policy = |max_unbounded_rows, block_unsafe_ddl| SafetyPolicy {
            max_unbounded_rows,
            block_unsafe_ddl,
            find_loops: false,
            redact_literals: true,
        };
        assert!(SafetyLog::new(policy(0, false)).observer().is_none());
        let mut w = Wire::new(5, false, 64);
        w.query("CREATE INDEX i ON t (a)", 0, b'I');
        assert_eq!(w.ddl(), vec![]);
        let mut w = Wire::new(0, true, 64);
        w.query("SELECT * FROM t", 5000, b'I');
        assert!(w.log.findings().unbounded_selects.is_empty());
    }

    #[test]
    fn comments_name_the_call_site_and_nothing_else() {
        let mut w = Wire::new(1, true, 64);
        w.query("SELECT * FROM t /*file='a.py',line='1'*/", 5, b'I');
        w.query("SELECT * FROM t /*file='b.py',line='2'*/;", 5, b'I');
        w.query("SELECT * FROM t; /* b.py:2 */", 5, b'I');
        w.query("SELECT * FROM t", 5, b'I');
        let found = w.log.findings().unbounded_selects;
        assert_eq!((found.len(), found[0].executions), (1, 4));
        assert_eq!(found[0].origin.as_ref().unwrap().label(), "b.py:2");
        assert_eq!(found[0].shape, sql_shape("SELECT * FROM t"));
    }

    fn loops(w: &mut Wire) -> Vec<(String, u64, u64)> {
        w.tap = w.log.observer().unwrap();
        w.log.findings().possible_loops.into_iter().map(|l| (l.shape, l.longest, l.loops)).collect()
    }

    #[test]
    fn a_query_repeated_with_other_values_is_a_possible_loop() {
        let mut w = Wire::new(0, false, 1024);
        for id in 0..6 {
            w.query(&format!("SELECT * FROM users WHERE id = {id} FOR UPDATE"), 1, b'I');
            w.query("INSERT INTO log (a) VALUES (1)", 0, b'I');
            // Not a lookup, always the same value, and not the application's.
            w.query("SELECT * FROM users", 1, b'I');
            w.query("SELECT * FROM flags WHERE id = 1", 1, b'I');
            w.query(&format!("SELECT relname FROM pg_class WHERE oid = {id}"), 1, b'I');
        }
        assert_eq!(loops(&mut w), [("select * from users where id = ? for update".to_owned(), 6, 1)]);
    }

    #[test]
    fn the_rollback_between_two_tests_ends_a_loop() {
        for end in ["ROLLBACK", "ROLLBACK TO SAVEPOINT s", "CREATE TABLE t (a int)"] {
            let mut w = Wire::new(0, false, 1024);
            for id in 0..20 {
                w.query(&format!("SELECT * FROM users WHERE id = {id}"), 1, b'T');
                if id % 4 == 3 {
                    w.query(end, 0, b'T');
                }
            }
            assert_eq!(loops(&mut w), [], "{end}");
        }
        let mut w = Wire::new(0, false, 1024);
        for id in 0..20 {
            w.query("SAVEPOINT s", 0, b'T');
            w.query(&format!("SELECT * FROM users WHERE id = {id}"), 1, b'T');
            w.query("RELEASE SAVEPOINT s", 0, b'T');
        }
        assert_eq!(loops(&mut w).len(), 1);
    }

    #[test]
    fn bound_values_are_compared_and_never_shown() {
        for same in [false, true] {
            let mut w = Wire::new(0, false, 3);
            w.client(b'P', b"s1\0SELECT * FROM users WHERE id = $1\0\0\0");
            for id in b'0'..b'8' {
                let id = if same { b'0' } else { id };
                w.client(b'B', &[&b"\0s1\0\0\0\0\x01\0\0\0\x01"[..], &[id], b"\0\0"].concat());
                w.client(b'E', b"\0\0\0\0\0");
                w.client(b'S', b"");
                w.rows(1);
                w.server(b'C', b"SELECT 1\0");
                w.server(b'Z', b"I");
            }
            assert_eq!(loops(&mut w).len(), usize::from(!same));
        }
    }
}
