//! Keys that a run wrote itself.
//!
//! `ci-gate` and `audit` only. On a fresh database every table counts its ids from 1. If a test
//! inserts a row, gets 2 back and looks it up, that 2 has nothing to do with an older query which
//! also returned a 2. So every `INSERT` and `UPDATE ... RETURNING` is noted, and a result that was
//! read before it no longer explains lookups of the returned keys. A result read later does.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use bytes::Bytes;
use rowtrap_ast::fast_hash64;
use rowtrap_wire::{
    CompactKey, KeyFamily, RowDescription, SelectedColSpec, scan_datarow_selected_columns,
};

use crate::lineage::{AFFINITY_LOOSE, MAX_LINEAGE_ROWS_PER_SOURCE, fk_affinity_tier, names_table};

/// Written keys remembered for the whole run. The oldest go first.
const MAX_WRITTEN_KEYS: usize = 100_000;
/// Name matches a connection remembers.
const MAX_CACHED_TIERS: usize = 4096;

/// The table that a statement writes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WriteTarget {
    table: Arc<str>,
    /// Every row it returns is new. An `UPDATE` or an upsert can return rows that were read before.
    inserts: bool,
}

impl WriteTarget {
    /// Reads the text, because the SQL parser does not know all of PostgreSQL's writes.
    pub fn of(sql: &str) -> Option<Self> {
        let mut words = sql.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',')).filter(|w| !w.is_empty());
        let is = |word: &str, any_of: &[&str]| any_of.iter().any(|w| word.eq_ignore_ascii_case(w));
        let mut last = words.next().filter(|w| is(w, &["insert", "update", "merge", "with"]))?;
        let inserts = loop {
            if is(last, &["update"]) {
                break false;
            }
            let word = words.next()?;
            if is(word, &["into"]) && is(last, &["insert", "merge"]) {
                break is(last, &["insert"]);
            }
            // `FOR UPDATE` locks and `DO UPDATE` belongs to an INSERT.
            last = if is(word, &["update"]) && is(last, &["for", "do", "key"]) { "" } else { word };
        };
        let name = words.find(|w| !is(w, &["only"]))?;
        let table = name.rsplit('.').next().unwrap_or(name).trim_matches('"').to_ascii_lowercase();
        let mut last = "";
        let upsert = words.any(|w| is(std::mem::replace(&mut last, w), &["on"]) && is(w, &["conflict"]));
        (!table.is_empty()).then(|| Self { table: Arc::from(table), inserts: inserts && !upsert })
    }
}

#[derive(Debug)]
struct WrittenColumn {
    database: Arc<str>,
    table: Arc<str>,
    name: Arc<str>,
    /// Hash of the table and column names.
    name_hash: u64,
}

#[derive(Debug, Clone)]
struct Written {
    column: Arc<WrittenColumn>,
    /// When the last statement that returned the key was sent, and the last one that inserted it.
    sent_at: Instant,
    inserted_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct State {
    keys: HashMap<CompactKey, Vec<Written>>,
    /// The entries of `keys`, oldest first.
    order: VecDeque<(CompactKey, Arc<WrittenColumn>)>,
    /// Database -> when its schema was last changed.
    schema_changes: HashMap<Arc<str>, Instant>,
}

/// A write that returned the key a lookup asks for.
#[derive(Debug)]
pub(crate) struct Overwrite {
    written: Written,
    /// How well the written column fits the lookup.
    tier: u8,
}

impl Overwrite {
    /// Whether the key can no longer come from a result that was read at `read_at`, whose column
    /// `parent` fits the lookup with `tier`.
    ///
    /// A foreign key that names the older result's table still points there: in a loop over `users`
    /// that inserts an order for each, `profiles.user_id` is a user, whatever the order's id is.
    pub fn hides(&self, key: &CompactKey, parent: (&str, &str), tier: u8, read_at: Instant) -> bool {
        let Written { column, sent_at, inserted_at } = &self.written;
        if *column.table == *parent.0 && column.name.eq_ignore_ascii_case(parent.1) {
            // A loop may update every row that it has listed.
            return inserted_at.is_some_and(|at| read_at <= at);
        }
        // Two tables never make up the same UUID. The write copied it from the older result.
        !matches!(key, CompactKey::Uuid(_)) && self.tier >= tier && read_at <= *sent_at
    }
}

/// What one run has written, on all of its connections.
#[derive(Debug, Default)]
pub(crate) struct WriteLog {
    state: RwLock<State>,
}

impl WriteLog {
    /// Notes the rows a write returned. It was sent at `sent_at`.
    pub fn record(&self, database: &Arc<str>, target: &WriteTarget, desc: &RowDescription, rows: &[Bytes], sent_at: Instant) {
        let mut columns = Vec::new();
        let mut specs = Vec::new();
        for (col_index, field) in desc.fields.iter().enumerate() {
            if KeyFamily::from_oid(field.type_oid).is_none() || is_copied(&field.name, &target.table) {
                continue;
            }
            specs.push(SelectedColSpec {
                col_index,
                lineage_col_pos: columns.len(),
                type_oid: field.type_oid,
                format_code: field.format_code,
            });
            columns.push(Arc::new(WrittenColumn {
                database: database.clone(),
                table: target.table.clone(),
                name: Arc::from(field.name.as_str()),
                name_hash: fast_hash64(&format!("{}.{}", target.table, field.name)),
            }));
        }
        let Ok(mut state) = self.state.write() else {
            return;
        };
        let state = &mut *state;
        for row in rows.iter().take(MAX_LINEAGE_ROWS_PER_SOURCE) {
            let _ = scan_datarow_selected_columns(row, &specs, |pos, key| {
                let column = &columns[pos];
                let inserted_at = target.inserts.then_some(sent_at);
                let writes = state.keys.entry(key.clone()).or_default();
                let same = |w: &&mut Written| w.column.name_hash == column.name_hash && w.column.database == column.database;
                if let Some(earlier) = writes.iter_mut().find(same) {
                    earlier.sent_at = earlier.sent_at.max(sent_at);
                    earlier.inserted_at = earlier.inserted_at.max(inserted_at);
                } else {
                    writes.push(Written { column: column.clone(), sent_at, inserted_at });
                    state.order.push_back((key, column.clone()));
                }
            });
        }
        while state.order.len() > MAX_WRITTEN_KEYS {
            let Some((key, column)) = state.order.pop_front() else {
                break;
            };
            if let Some(writes) = state.keys.get_mut(&key) {
                writes.retain(|w| !Arc::ptr_eq(&w.column, &column));
                if writes.is_empty() {
                    state.keys.remove(&key);
                }
            }
        }
    }

    /// Notes DDL that was sent at `sent_at` and has succeeded.
    pub fn schema_changed(&self, database: &Arc<str>, sent_at: Instant) {
        if let Ok(mut state) = self.state.write() {
            let last = state.schema_changes.entry(database.clone()).or_insert(sent_at);
            *last = (*last).max(sent_at);
        }
    }

    pub fn last_schema_change(&self, database: &str) -> Option<Instant> {
        self.state.read().ok()?.schema_changes.get(database).copied()
    }
}

/// `RETURNING *` also returns foreign keys, and those come from somewhere else.
fn is_copied(column: &str, table: &str) -> bool {
    column
        .strip_suffix("_id")
        .or_else(|| column.strip_suffix("Id"))
        .is_some_and(|base| !names_table(&base.to_ascii_lowercase(), table))
}

/// One connection's view of the [`WriteLog`].
#[derive(Debug, Default)]
pub(crate) struct WriteView {
    pub log: Arc<WriteLog>,
    pub database: Arc<str>,
    /// (written column, child column) -> how well their names match.
    tiers: HashMap<(u64, u64), u8>,
}

impl WriteView {
    pub fn new(log: Arc<WriteLog>, database: Arc<str>) -> Self {
        Self { log, database, tiers: HashMap::new() }
    }

    /// The writes that could be where a lookup got `key` from.
    pub fn of_key(&mut self, key: &CompactKey, child_table: &str, child_column: &str) -> Vec<Overwrite> {
        let Ok(state) = self.log.state.read() else {
            return Vec::new();
        };
        let Some(writes) = state.keys.get(key) else {
            return Vec::new();
        };
        if self.tiers.len() >= MAX_CACHED_TIERS {
            self.tiers.clear();
        }
        let child_hash = fast_hash64(&format!("{child_table}.{child_column}"));
        writes
            .iter()
            .filter(|w| w.column.database == self.database)
            .map(|w| {
                let tier = *self
                    .tiers
                    .entry((w.column.name_hash, child_hash))
                    .or_insert_with(|| fk_affinity_tier(&w.column.table, &w.column.name, child_table, child_column));
                Overwrite { written: w.clone(), tier }
            })
            .filter(|o| o.tier >= AFFINITY_LOOSE)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_written_table_is_read_from_the_text() {
        for (sql, table, inserts) in [
            (r#"INSERT INTO "public"."api_check" ("name") VALUES ($1) RETURNING "api_check"."id""#, "api_check", true),
            ("insert into Books(title) values ('a') returning id", "books", true),
            ("INSERT INTO tags (n) VALUES (1) ON CONFLICT (n) DO UPDATE SET n = 1 RETURNING id", "tags", false),
            ("UPDATE ONLY jobs SET state = 1 WHERE id = 2 RETURNING id", "jobs", false),
            ("WITH j AS (SELECT id FROM jobs FOR UPDATE SKIP LOCKED) UPDATE runs r SET a = 1 FROM j RETURNING r.id", "runs", false),
            ("WITH a AS (INSERT INTO x (b) VALUES (1) RETURNING id) SELECT id FROM a", "x", true),
            ("MERGE INTO stock s USING d ON s.id = d.id WHEN MATCHED THEN DO NOTHING RETURNING s.id", "stock", false),
        ] {
            assert_eq!(WriteTarget::of(sql), Some(WriteTarget { table: Arc::from(table), inserts }), "{sql}");
        }
        for sql in ["", "SELECT id FROM a FOR UPDATE", "DELETE FROM a RETURNING id", "WITH a AS (SELECT 1) SELECT * FROM a", "UPDATE", "INSERT INTO"] {
            assert_eq!(WriteTarget::of(sql), None, "{sql}");
        }
    }

    #[test]
    fn foreign_keys_in_returned_rows_are_not_new() {
        for (column, copied) in [("id", false), ("order_id", false), ("uuid", false), ("customer_id", true), ("customerId", true), ("page_ptr_id", true)] {
            assert_eq!(is_copied(column, "orders"), copied, "{column}");
        }
    }

    #[test]
    fn a_write_only_hides_older_results_that_fit_no_better() {
        let (exact, role) = (AFFINITY_LOOSE + 3, AFFINITY_LOOSE + 1);
        let before = Instant::now();
        let sent_at = before + std::time::Duration::from_millis(1);
        let after = sent_at + std::time::Duration::from_millis(1);
        let write = |inserts: bool, tier| {
            let column = WrittenColumn { database: "app".into(), table: "orders".into(), name: "id".into(), name_hash: 0 };
            let written = Written { column: Arc::new(column), sent_at, inserted_at: inserts.then_some(sent_at) };
            Overwrite { written, tier }
        };
        let (id, uuid) = (CompactKey::Int(1), CompactKey::Uuid([1; 16]));
        // (key, inserted, how well the write fits, older result, how well that fits, read at, hidden)
        for (key, inserts, tier, parent, parent_tier, read_at, hidden) in [
            (&id, true, exact, ("users", "id"), role, before, true),
            (&id, true, role, ("users", "id"), role, before, true),
            (&id, false, exact, ("users", "id"), role, before, true),
            (&id, true, role, ("users", "id"), exact, before, false),
            (&id, true, exact, ("users", "id"), role, after, false),
            // The table's own rows: new after an INSERT, and the listed ones after an UPDATE.
            (&id, true, role, ("orders", "id"), exact, before, true),
            (&id, false, exact, ("orders", "id"), exact, before, false),
            (&uuid, true, exact, ("users", "id"), role, before, false),
            (&uuid, true, exact, ("orders", "id"), exact, before, true),
        ] {
            let got = write(inserts, tier).hides(key, parent, parent_tier, read_at);
            assert_eq!(got, hidden, "{key:?} inserts={inserts} {tier} {parent:?} {parent_tier}");
        }
    }
}
