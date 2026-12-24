//! `ci-gate` and `audit`: forwards every frame exactly as it is, and watches what the queries do.
//!
//! Nothing here can change an answer, so unlike the proxy it may also learn from what the proxy has
//! to refuse: several queries in one round trip, row limits, writes, or SQL that it cannot parse.

use std::sync::Mutex;

use rowtrap_ast::{SchemaEffect, fast_hash64, schema_effect};

use super::*;
use crate::lineage::AuditLookup;
use crate::origin::{Origin, split_comments};
use crate::pool::{Observed, OwnMatch, PendingLookup, PoolCandidate, PoolLookup};
use crate::telemetry::ChainChild;
use crate::writes::WriteTarget;

/// Statements whose description is remembered.
const MAX_DESCRIBED: usize = 1024;

/// What the query that is running now belongs to.
#[derive(Default)]
pub(super) struct RunningQuery {
    origin: Option<Arc<Origin>>,
    /// The chain this connection counted it in.
    chain: Option<ChainId>,
    /// The bursts that the pool counted it in.
    pooled: Vec<PendingLookup>,
    /// Its child templates, if it asked for the key of a known parent.
    lookups: Vec<u64>,
}

/// What a connection has prepared.
#[derive(Default)]
pub(super) struct Prepared {
    statements: HashMap<String, Arc<Statement>>,
    portals: HashMap<String, Arc<Portal>>,
    /// Hash of the SQL and its declared types -> what PostgreSQL said about it. Some drivers send
    /// the same `Parse` again to run a query, but don't ask for its description a second time.
    described: HashMap<u64, Arc<Mutex<Description>>>,
    /// After an error PostgreSQL ignores everything up to the next `Sync`.
    ignored_until_sync: bool,
}

#[derive(Debug, Default)]
struct Description {
    param_oids: Option<Vec<u32>>,
    row_desc: Option<Arc<RowDescription>>,
}

/// A prepared statement. It never changes: a new `Parse` with the same name makes another one, and
/// queries that are under way keep the one they were sent for, even if it has been closed.
#[derive(Debug)]
struct Statement {
    query: Arc<Query>,
    declared_oids: Vec<u32>,
    description: Arc<Mutex<Description>>,
}

/// A query, whichever way it was sent.
#[derive(Debug)]
struct Query {
    /// Without comments: what findings are matched and labelled by.
    sql: Arc<str>,
    /// The call site that a comment names.
    origin: Option<Arc<Origin>>,
    analysis: Arc<StatementAnalysis>,
    schema_effect: SchemaEffect,
    learns: Learns,
}

/// What the rows of a query are good for.
#[derive(Debug, Clone, PartialEq)]
enum Learns {
    Nothing,
    /// Their keys can explain later queries.
    Keys,
    /// Their keys are new.
    WrittenKeys(WriteTarget),
}

impl Query {
    fn new(sql: Arc<str>, origin: Option<Arc<Origin>>, analysis: Arc<StatementAnalysis>) -> Self {
        let failed_closed = matches!(*analysis, StatementAnalysis::FailClosed { .. });
        let learns = if !failed_closed || is_readable(&sql, analysis.mutates_session_state()) {
            Learns::Keys
        } else {
            WriteTarget::of(&sql).map_or(Learns::Nothing, Learns::WrittenKeys)
        };
        let schema_effect = if failed_closed { schema_effect(&sql) } else { SchemaEffect::None };
        Self { sql, origin, analysis, schema_effect, learns }
    }
}

/// A statement with its parameters.
#[derive(Debug)]
struct Portal {
    statement: Arc<Statement>,
    param_formats: Vec<i16>,
    params: Vec<Option<Bytes>>,
    result_formats: Vec<i16>,
    /// Set once it has run. With a row limit it can run again for the next rows.
    has_run: std::sync::atomic::AtomicBool,
}

/// One query that PostgreSQL is working on.
struct Execution {
    query: Arc<Query>,
    sent_at: Instant,
    /// Whether its rows are kept.
    learns: bool,
    /// Its place in a loop: the child template and the parent's result.
    link: Option<(u64, u64)>,
    row_desc: Option<Arc<RowDescription>>,
    rows: Vec<Bytes>,
}

/// An answer that PostgreSQL still owes. They come in the order of the messages.
enum Answer {
    Parse { name: String, statement: Arc<Statement>, replaced: Option<Arc<Statement>> },
    Close { name: String, statement: Option<Arc<Statement>> },
    DescribeStatement(Option<Arc<Statement>>),
    DescribePortal(Option<Arc<Portal>>),
    /// Without an execution if the portal is unknown, for example an SQL cursor.
    Execute { portal: Option<Arc<Portal>>, execution: Option<Execution> },
    Bind,
}

fn description(of: &Mutex<Description>) -> std::sync::MutexGuard<'_, Description> {
    of.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Portal {
    /// The columns, in the formats that the client asked for.
    fn row_desc(&self) -> Option<Arc<RowDescription>> {
        let described = description(&self.statement.description).row_desc.clone()?;
        // A statement's own description always says text.
        Some(Arc::new(described.with_result_formats(&self.result_formats)))
    }
}

impl Execution {
    fn keep_row(&mut self, row: &Bytes) {
        if self.learns && self.rows.len() <= MAX_LINEAGE_ROWS_PER_SOURCE {
            self.rows.push(row.clone());
        }
    }
}

impl ConnectionSession {
    /// `ci-gate` only counts queries. `audit` also says what the proxy would save, so it has to
    /// leave out what the proxy may not touch.
    fn usage(&self) -> Usage {
        if self.config.safety.is_some() { Usage::Watch } else { Usage::Rewrite }
    }

    fn count_queries(&self, n: u64) {
        for counter in [
            &self.telemetry.frontend_queries_total,
            &self.telemetry.backend_queries_total,
            &self.telemetry.passthrough_queries_total,
        ] {
            counter.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub(super) async fn tap_simple_query(&mut self, raw_frame: &RawFrame, sql: &str) -> Result<(), WireError> {
        self.detector.forget_older_schema();
        self.count_queries(1);
        let split = split_comments(sql);
        let (sql, origin) = match &split {
            Some((clean, origin)) => (clean.as_str(), origin.clone()),
            None => (sql, None),
        };
        let (analysis, int) = match try_lookup_simple_eq_int_cached(sql, self.usage()) {
            Some((analysis, int)) => (analysis, Some(int)),
            None => (analyze_sql_cached(sql, self.usage()), None),
        };
        let label = match analysis.as_ref() {
            StatementAnalysis::Eligible(analyzed) => analyzed.original_sql.clone(),
            _ => Arc::from(sql),
        };
        let query = Arc::new(Query::new(label, origin, analysis));
        let mut execution = self.start(&query);
        if let (StatementAnalysis::Eligible(analyzed), true) = (query.analysis.as_ref(), execution.learns) {
            execution.link = match (int, analyzed.slots.as_slice()) {
                (Some(int), [slot])
                    if analyzed.max_param_index == 1
                        && matches!(slot.binding, SlotBinding::Placeholder { param_index: 1 }) =>
                {
                    let candidate = ExtractedSlotCandidate {
                        slot,
                        candidate_keys: [Some(CompactKey::Int(int)), None, None],
                        candidate_len: 1,
                        other_params: Vec::new(),
                        other_param_oids: Vec::new(),
                        non_target_params_hash: 0,
                    };
                    self.count_lookup(analyzed, &[candidate])
                }
                _ => self.count_lookup(analyzed, &extract_simple_slot_candidates(analyzed)),
            };
        }

        let mut out = BytesMut::with_capacity(5 + raw_frame.payload.len());
        raw_frame.encode_into(&mut out);
        self.sleep_sim_rtt().await;
        self.upstream.write_all(&out).await?;
        self.upstream.flush().await?;

        self.write_buf.clear();
        let mut client_wait = Duration::ZERO;
        let mut failed = false;
        loop {
            let frame = self.next_answer().await?;
            match frame.tag {
                b'G' | b'H' | b'W' => return self.relay_timed_copy(frame, execution.sent_at).await,
                // Several statements in one string: the label only fits the first result.
                b'T' if execution.row_desc.is_some() => execution.learns = false,
                b'T' => execution.row_desc = RowDescription::parse(frame.payload.clone()).ok().map(Arc::new),
                b'D' => execution.keep_row(&frame.payload),
                b'E' => failed = true,
                b'Z' if !frame.payload.is_empty() => {
                    self.tx_status = frame.payload[0];
                    frame.encode_into(&mut self.write_buf);
                    break;
                }
                _ => {}
            }
            frame.encode_into(&mut self.write_buf);
            client_wait += self.pass_on_if_long().await?;
        }
        self.finish_query(execution.sent_at.elapsed().saturating_sub(client_wait).as_nanos() as u64);
        let done = if failed { None } else { Some(execution) };
        if let Some(execution) = &done {
            self.publish(execution);
        }
        self.pass_on().await?;
        self.learn(done);
        Ok(())
    }

    /// Everything the client sends up to a `Sync` or `Flush`.
    pub(super) async fn tap_extended_flight(&mut self, flight: Vec<(RawFrame, FrontendMsg)>) -> Result<(), WireError> {
        self.detector.forget_older_schema();
        let ends_with = |end: fn(&FrontendMsg) -> bool| flight.last().is_some_and(|(_, m)| end(m));
        let ends_with_sync = ends_with(|m| matches!(m, FrontendMsg::Sync));
        let ends_with_terminate = ends_with(|m| matches!(m, FrontendMsg::Terminate));
        let is_ignored = self.prepared.ignored_until_sync;

        let mut out = BytesMut::with_capacity(512);
        let mut answers = VecDeque::new();
        let mut invalidates_unrun = false;
        for (raw, msg) in &flight {
            raw.encode_into(&mut out);
            match msg {
                FrontendMsg::Parse { stmt_name, query, param_oids } => {
                    let statement = self.prepare(query, param_oids);
                    invalidates_unrun |= matches!(
                        statement.query.analysis.as_ref(),
                        StatementAnalysis::FailClosed { invalidate_buffer, mutates_session_state, plan_hygiene, .. }
                            if *invalidate_buffer || *mutates_session_state || *plan_hygiene != PlanHygieneAction::None
                    );
                    let replaced = self.prepared.statements.insert(stmt_name.clone(), statement.clone());
                    answers.push_back(Answer::Parse { name: stmt_name.clone(), statement, replaced });
                }
                FrontendMsg::Bind { portal_name: portal, stmt_name, param_formats, params, result_formats } => {
                    match self.prepared.statements.get(stmt_name) {
                        Some(statement) => {
                            let bound = Portal {
                                statement: statement.clone(),
                                param_formats: param_formats.clone(),
                                params: params.clone(),
                                result_formats: result_formats.clone(),
                                has_run: false.into(),
                            };
                            self.prepared.portals.insert(portal.clone(), Arc::new(bound));
                        }
                        None => {
                            self.prepared.portals.remove(portal);
                        }
                    }
                    answers.push_back(Answer::Bind);
                }
                FrontendMsg::Describe { kind: b'S', name } => {
                    answers.push_back(Answer::DescribeStatement(self.prepared.statements.get(name).cloned()));
                }
                FrontendMsg::Describe { name, .. } => {
                    answers.push_back(Answer::DescribePortal(self.prepared.portals.get(name).cloned()));
                }
                FrontendMsg::Execute { portal_name: portal, .. } => {
                    let portal = self.prepared.portals.get(portal).cloned();
                    answers.push_back(Answer::Execute { portal, execution: None });
                }
                FrontendMsg::Close { kind: b'S', name } => {
                    let statement = self.prepared.statements.remove(name);
                    answers.push_back(Answer::Close { name: name.clone(), statement });
                }
                FrontendMsg::Close { name, .. } => {
                    self.prepared.portals.remove(name);
                    answers.push_back(Answer::Close { name: String::new(), statement: None });
                }
                FrontendMsg::Sync | FrontendMsg::Flush | FrontendMsg::Terminate => {}
                FrontendMsg::Query { .. } | FrontendMsg::Other { .. } => {
                    self.tap_barrier(true, &PlanHygieneAction::None);
                }
            }
        }
        self.start_all(&mut answers, invalidates_unrun, is_ignored);

        let sent_at = Instant::now();
        self.sleep_sim_rtt().await;
        self.upstream.write_all(&out).await?;
        self.upstream.flush().await?;
        if ends_with_terminate || (is_ignored && !ends_with_sync) {
            return Ok(());
        }

        self.write_buf.clear();
        let mut client_wait = Duration::ZERO;
        let mut done = Vec::new();
        while ends_with_sync || !answers.is_empty() {
            let frame = self.next_answer().await?;
            match frame.tag {
                b'G' | b'H' | b'W' => return self.relay_timed_copy(frame, sent_at).await,
                b't' => {
                    if let (Some(Answer::DescribeStatement(Some(statement))), Ok(oids)) =
                        (answers.front(), parse_parameter_description(&frame.payload))
                    {
                        description(&statement.description).param_oids = Some(oids);
                    }
                }
                b'T' => {
                    let statement = match answers.pop_front() {
                        Some(Answer::DescribeStatement(statement)) => statement,
                        Some(Answer::DescribePortal(portal)) => portal.map(|p| p.statement.clone()),
                        _ => None,
                    };
                    if let (Some(statement), Ok(columns)) = (statement, RowDescription::parse(frame.payload.clone())) {
                        description(&statement.description).row_desc = Some(Arc::new(columns));
                    }
                }
                b'D' => {
                    if let Some(Answer::Execute { execution: Some(execution), .. }) = answers.front_mut() {
                        execution.keep_row(&frame.payload);
                    }
                }
                b'C' | b'I' | b's' => {
                    if let Some(Answer::Execute { portal, execution: Some(mut execution) }) = answers.pop_front() {
                        execution.row_desc = portal.and_then(|p| p.row_desc());
                        // Before the client gets the end of the result, or another connection could be
                        // faster with the first lookup.
                        self.publish(&execution);
                        done.push(execution);
                    }
                }
                b'1' | b'2' | b'3' | b'n' => {
                    answers.pop_front();
                }
                b'E' => {
                    self.prepared.undo(&mut answers);
                    self.prepared.ignored_until_sync = !ends_with_sync;
                }
                b'Z' if !frame.payload.is_empty() => {
                    self.tx_status = frame.payload[0];
                    self.prepared.undo(&mut answers);
                    self.prepared.ignored_until_sync = false;
                    if self.tx_status == b'I' {
                        self.prepared.portals.clear();
                    }
                    frame.encode_into(&mut self.write_buf);
                    break;
                }
                _ => {}
            }
            frame.encode_into(&mut self.write_buf);
            client_wait += self.pass_on_if_long().await?;
        }
        self.finish_query(sent_at.elapsed().saturating_sub(client_wait).as_nanos() as u64);
        self.pass_on().await?;
        self.learn(done);
        Ok(())
    }

    fn prepare(&mut self, sql: &str, declared_oids: &[u32]) -> Arc<Statement> {
        let split = split_comments(sql);
        let (clean, origin) = match &split {
            Some((clean, origin)) => (clean.as_str(), origin.clone()),
            None => (sql, None),
        };
        let analysis = analyze_sql_cached(clean, self.usage());
        let label = match analysis.as_ref() {
            StatementAnalysis::Eligible(analyzed) => analyzed.original_sql.clone(),
            _ => Arc::from(clean),
        };
        let described = &mut self.prepared.described;
        let key = fast_hash64(&format!("{clean}\n{declared_oids:?}"));
        if described.len() >= MAX_DESCRIBED && !described.contains_key(&key) {
            described.clear();
        }
        Arc::new(Statement {
            query: Arc::new(Query::new(label, origin, analysis)),
            declared_oids: declared_oids.to_vec(),
            description: described.entry(key).or_default().clone(),
        })
    }

    /// Notes the effects of every query in a flight, and finds the loop it belongs to.
    fn start_all(&mut self, answers: &mut VecDeque<Answer>, invalidates_unrun: bool, is_ignored: bool) {
        let mut portals = Vec::new();
        for answer in answers.iter() {
            if let Answer::Execute { portal, .. } = answer {
                portals.push(portal.clone());
            }
        }
        if portals.is_empty() {
            if invalidates_unrun {
                self.telemetry.fail_closed_total.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        self.count_queries(portals.len() as u64);
        // Lookups that share a round trip are batched already.
        let reads = |p: &&Arc<Portal>| !matches!(*p.statement.query.analysis, StatementAnalysis::FailClosed { .. });
        let is_only_read = portals.iter().flatten().filter(reads).count() == 1;
        let mut started = portals.into_iter().map(|portal| {
            let portal = portal.filter(|_| !is_ignored)?;
            let query = &portal.statement.query;
            let mut execution = self.start(query);
            let is_first_run = !portal.has_run.swap(true, Ordering::Relaxed);
            if let (StatementAnalysis::Eligible(analyzed), true) =
                (query.analysis.as_ref(), execution.learns && is_first_run && is_only_read)
            {
                let resolved = description(&portal.statement.description).param_oids.clone();
                let candidates = extract_extended_slot_candidates(
                    analyzed,
                    resolved.as_deref(),
                    &portal.statement.declared_oids,
                    &portal.param_formats,
                    &portal.params,
                );
                execution.link = self.count_lookup(analyzed, &candidates);
            }
            Some(execution)
        });
        for answer in answers.iter_mut() {
            if let Answer::Execute { execution, .. } = answer {
                *execution = started.next().flatten();
            }
        }
    }

    /// Notes what a query does to earlier results. It is sent right after this.
    fn start(&mut self, query: &Arc<Query>) -> Execution {
        if let StatementAnalysis::FailClosed { invalidate_buffer, mutates_session_state, plan_hygiene, .. } =
            query.analysis.as_ref()
        {
            self.telemetry.fail_closed_total.fetch_add(1, Ordering::Relaxed);
            let watches = self.usage() == Usage::Watch;
            // A table that only this connection can see is no reason to forget the others.
            let is_temporary = query.schema_effect == SchemaEffect::Temporary && !mutates_session_state;
            if is_temporary && watches {
                self.detector.note_write();
            } else if is_temporary {
                self.end_loops(false);
            } else if query.learns == Learns::Keys && *plan_hygiene == PlanHygieneAction::None {
                self.telemetry.barrier_events_total.fetch_add(1, Ordering::Relaxed);
                self.detector.end_batches();
            } else if *invalidate_buffer || *mutates_session_state || *plan_hygiene != PlanHygieneAction::None {
                self.tap_barrier(*mutates_session_state || *plan_hygiene == PlanHygieneAction::ResetAllPlans, plan_hygiene);
            }
            if is_write_in_loop(&query.analysis) {
                self.detector.note_write();
            }
        }
        if query.origin.is_some() {
            self.running.origin.clone_from(&query.origin);
        }
        Execution {
            query: query.clone(),
            sent_at: Instant::now(),
            learns: query.learns != Learns::Nothing && self.speculation_permitted(),
            link: None,
            row_desc: None,
            rows: Vec::new(),
        }
    }

    /// Nothing after this belongs to a loop from before. If it `forgets_results`, what was read before
    /// also explains no later query.
    pub(super) fn tap_barrier(&mut self, forgets_results: bool, hygiene: &PlanHygieneAction) {
        self.telemetry.barrier_events_total.fetch_add(1, Ordering::Relaxed);
        self.end_loops(forgets_results);
        if forgets_results {
            // Another `search_path` or schema can give the same SQL other types.
            self.prepared.described.clear();
        }
        if let PlanHygieneAction::DeallocateOne(name) = hygiene {
            self.prepared.statements.remove(name);
        }
    }

    fn end_loops(&mut self, forgets_results: bool) {
        let had_loops = self.detector.end_loops();
        if forgets_results {
            self.detector.clear_all_lineage();
        }
        if had_loops {
            self.telemetry.mvcc_write_flushes.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts a lookup in the loop it belongs to. Returns its child template and the result that
    /// holds its key.
    fn count_lookup(&mut self, analyzed: &AnalyzedSelect, candidates: &[ExtractedSlotCandidate<'_>]) -> Option<(u64, u64)> {
        for cand in candidates {
            let (pooled, overruled) = self.pool_candidates(analyzed, cand);
            let lookup = AuditLookup {
                template_hash: cand.slot.template_hash,
                slot_id: cand.slot.slot_id,
                non_target_params_hash: cand.non_target_params_hash,
                child_table: &analyzed.primary_table,
                child_column: &cand.slot.column_name,
                keys: &cand.keys_slice(),
            };
            let found = if overruled { None } else { self.detector.count_lookup(&lookup, self.config.micro_buffer_ttl) };
            let Some(found) = found else {
                self.observe_pooled(analyzed, cand, &pooled, OwnMatch::None, false);
                continue;
            };
            for moved in self.detector.take_reattributions() {
                self.telemetry.reattribute(&moved);
            }
            let earlier_are_counted = self.observe_pooled(analyzed, cand, &pooled, found.own, found.is_first_report);
            if let Some((parent, amounts)) = self.detector.report_lookup(&found, earlier_are_counted) {
                self.telemetry.add_chain(&parent, &pool_lookup(analyzed, cand).child, &amounts);
                self.running.chain = Some(ChainId::of(&parent, cand.slot.template_hash));
            }
            return found.source_id.map(|id| (cand.slot.template_hash, id));
        }
        None
    }

    /// Parents of a lookup on other connections. Also says whether they rule out the parent that
    /// this connection would guess: `authors.id` elsewhere names `author_id`, a local `tags.id`
    /// merely holds the same number.
    fn pool_candidates(&mut self, analyzed: &AnalyzedSelect, cand: &ExtractedSlotCandidate<'_>) -> (Vec<PoolCandidate>, bool) {
        let Some(pool) = &mut self.pool else {
            return (Vec::new(), false);
        };
        let keys = cand.keys_slice();
        let lookup = pool_lookup(analyzed, cand);
        let found = pool.candidates(&lookup, &keys);
        let overruled = pool.any_elsewhere(&found)
            && self
                .detector
                .own_parent_tier(lookup.child.table, lookup.child.column, &keys)
                .is_some_and(|tier| pool.names_parent(&found, tier));
        (found, overruled)
    }

    /// Returns true if the pool keeps counting this connection's earlier lookups in the loop.
    fn observe_pooled(
        &mut self,
        analyzed: &AnalyzedSelect,
        cand: &ExtractedSlotCandidate<'_>,
        candidates: &[PoolCandidate],
        own: OwnMatch,
        is_first_report: bool,
    ) -> bool {
        let observed = match &self.pool {
            Some(pool) => pool.observe(&pool_lookup(analyzed, cand), candidates, own, is_first_report, &self.telemetry),
            None => Observed::default(),
        };
        if own != OwnMatch::None || !observed.pending.is_empty() {
            self.running.lookups.push(cand.slot.template_hash);
        }
        self.running.pooled.extend(observed.pending);
        observed.keeps_seeds
    }

    /// The query that was sent last has finished after `db_ns`. Runs before the client gets the end
    /// of the answer, so that a report made as soon as the client is done is complete.
    pub(super) fn finish_query(&mut self, db_ns: u64) {
        if self.config.mode != ProxyMode::Audit {
            return;
        }
        self.telemetry.stage_upstream_exec_ns.fetch_add(db_ns, Ordering::Relaxed);
        self.telemetry.db_wait_ns.fetch_add(db_ns, Ordering::Relaxed);
        let origin = self.running.origin.take();
        let chain = self.running.chain.take();
        if self.running.lookups.is_empty() {
            return;
        }
        self.detector.finish_lookup(db_ns);
        self.telemetry.finish_lookup(&self.running.lookups, chain, db_ns, origin.as_ref());
        self.running.lookups.clear();
        if let Some(pool) = &self.pool {
            pool.finish(&mut self.running.pooled, db_ns, origin.as_ref(), &self.telemetry);
        }
    }

    /// Shares what a finished query did with the other connections.
    fn publish(&self, e: &Execution) {
        let writes = self.detector.writes();
        if e.query.schema_effect == SchemaEffect::Permanent {
            writes.log.schema_changed(&writes.database, e.sent_at);
        }
        let Some(row_desc) = e.row_desc.as_ref().filter(|_| !e.rows.is_empty()) else {
            return;
        };
        match &e.query.learns {
            Learns::Nothing => {}
            Learns::Keys => {
                if let Some(pool) = &self.pool {
                    pool.publish(&e.query.sql, e.query.analysis.primary_table(), row_desc, &e.rows);
                }
            }
            Learns::WrittenKeys(target) => writes.log.record(&writes.database, target, row_desc, &e.rows, e.sent_at),
        }
    }

    /// Remembers the keys that finished queries returned on this connection.
    fn learn(&mut self, done: impl IntoIterator<Item = Execution>) {
        for e in done {
            let Some(row_desc) = e.row_desc.filter(|_| e.query.learns == Learns::Keys && !e.rows.is_empty()) else {
                continue;
            };
            self.detector.note_new_rows(e.link.is_some(), e.rows.len());
            let table = e.query.analysis.primary_table();
            self.detector.record_result_rows(&e.query.sql, table, &row_desc, &e.rows, e.link);
        }
    }

    async fn next_answer(&mut self) -> Result<RawFrame, WireError> {
        read_raw_frame(&mut self.upstream, &mut self.upstream_buf)
            .await?
            .ok_or_else(|| WireError::Protocol("upstream closed in the middle of an answer".to_owned()))
    }

    async fn pass_on(&mut self) -> Result<(), WireError> {
        if !self.write_buf.is_empty() {
            self.client.write_all(&self.write_buf).await?;
            self.write_buf.clear();
        }
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        Ok(())
    }

    /// Returns how long the client kept it waiting.
    async fn pass_on_if_long(&mut self) -> Result<Duration, WireError> {
        if self.write_buf.len() < 65536 {
            return Ok(Duration::ZERO);
        }
        let started = Instant::now();
        self.client.write_all(&self.write_buf).await?;
        self.write_buf.clear();
        Ok(started.elapsed())
    }
}

impl Prepared {
    /// PostgreSQL ignored these messages, so the statements are what they were before.
    fn undo(&mut self, unanswered: &mut VecDeque<Answer>) {
        while let Some(answer) = unanswered.pop_back() {
            match answer {
                Answer::Parse { name, statement, replaced } => {
                    if self.statements.get(&name).is_some_and(|now| Arc::ptr_eq(now, &statement)) {
                        match replaced {
                            Some(replaced) => self.statements.insert(name, replaced),
                            None => self.statements.remove(&name),
                        };
                    }
                }
                Answer::Close { name, statement: Some(statement) } => {
                    self.statements.entry(name).or_insert(statement);
                }
                _ => {}
            }
        }
    }
}

fn pool_lookup<'a>(analyzed: &'a AnalyzedSelect, cand: &'a ExtractedSlotCandidate<'_>) -> PoolLookup<'a> {
    PoolLookup {
        child: ChainChild {
            hash: cand.slot.template_hash,
            template_sql: &cand.slot.template_sql,
            sql: &analyzed.original_sql,
            table: &analyzed.primary_table,
            column: &cand.slot.column_name,
        },
        slot_id: cand.slot.slot_id,
        non_target_params_hash: cand.non_target_params_hash,
    }
}

/// A statement that `Usage::Watch` lets a loop contain, although it makes earlier results stale.
fn is_write_in_loop(analysis: &StatementAnalysis) -> bool {
    matches!(
        analysis,
        StatementAnalysis::FailClosed { reason: FailClosedReason::NonSelectStatement, invalidate_buffer: false, .. }
    )
}

/// A SELECT that the proxy refuses to rewrite, for example because the SQL parser cannot read it,
/// can still be the parent of an N+1.
fn is_readable(sql: &str, mutates_session_state: bool) -> bool {
    !mutates_session_state && sql.trim_start().get(..6).is_some_and(|kw| kw.eq_ignore_ascii_case("select"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_selects_are_trackable() {
        assert!(is_readable("  select 1", false));
        assert!(!is_readable("SELECT set_config('a', 'b', false)", true));
        for sql in ["", "SEL", "UPDATE t SET a = 1 RETURNING id", "WITH x AS (DELETE FROM t) SELECT 1"] {
            assert!(!is_readable(sql, false), "{sql}");
        }
    }
}
