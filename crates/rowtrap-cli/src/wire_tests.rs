//! `ci-gate` from the client's bytes to the exit code, with a scripted PostgreSQL on loopback. The
//! flights are the ones that real drivers send, so no database and no driver is needed.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rowtrap_engine::{EngineConfig, IsolationPolicy, PoolIndex, ProxyMode, SafetyLog, SafetyPolicy, Telemetry, handle_client_connection};
use rowtrap_license::LicenseStatus;
use rowtrap_wire::{
    FieldDescriptor, FrontendMsg, OID_INT4, OID_INT8, OID_TEXT, OID_UUID, RawFrame, RowDescription, UpstreamTlsConfig,
    encode_bind, encode_bind_complete, encode_close, encode_close_complete, encode_command_complete_select, encode_data_row,
    encode_describe, encode_error_response, encode_execute, encode_no_data, encode_parameter_description, encode_parse,
    encode_parse_complete, encode_raw_frame, encode_ready_for_query, encode_row_description_with_formats, encode_simple_query,
    encode_sync, read_raw_frame, resolve_format_code,
};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::report::{AuditReport, CiGateReport, CiPolicy, CostAssumptions, EXIT_POLICY_VIOLATION};

/// A key as PostgreSQL would send it.
fn encoded(key: i64, oid: u32, format: i16) -> Bytes {
    match (oid, format) {
        (OID_INT4, 1) => Bytes::copy_from_slice(&(key as i32).to_be_bytes()),
        (OID_INT8, 1) => Bytes::copy_from_slice(&key.to_be_bytes()),
        (OID_UUID, 1) => Bytes::copy_from_slice(&(key as u128).to_be_bytes()),
        (OID_UUID, _) => Bytes::from(format!("00000000-0000-0000-0000-{key:012x}")),
        _ => Bytes::from(key.to_string()),
    }
}

/// Every byte in both directions, as it was sent and as it arrived.
#[derive(Default)]
struct Traffic {
    client_sent: Vec<u8>,
    server_got: Vec<u8>,
    server_sent: Vec<u8>,
    client_got: Vec<u8>,
}

/// Knows the lists it is given. Any other `SELECT id` returns the id it asks for, another SELECT one
/// text, and `INSERT` ids count from 1. With `LIMIT 1`, a list gives its next row each time.
struct Postgres {
    key_oid: u32,
    /// SQL -> the `id` column it returns.
    lists: HashMap<&'static str, Vec<i64>>,
    inserted: AtomicI64,
    /// Single rows that were read.
    taken: AtomicI64,
}

impl Postgres {
    fn run(&self, sql: &str, format: i16) -> Option<(RowDescription, Vec<Bytes>)> {
        let last_number = || sql.split(|c: char| !c.is_ascii_digit()).rfind(|n| !n.is_empty()).and_then(|n| n.parse().ok());
        let (name, oid, values) = if let Some(ids) = self.lists.get(sql) {
            let ids = if sql.ends_with("LIMIT 1") {
                let turn = self.taken.fetch_add(1, Ordering::Relaxed) as usize % ids.len();
                &ids[turn..=turn]
            } else {
                ids
            };
            ("id", self.key_oid, ids.iter().map(|&id| encoded(id, self.key_oid, format)).collect())
        } else if sql.starts_with("SELECT id") {
            ("id", self.key_oid, vec![encoded(last_number()?, self.key_oid, format)])
        } else if sql.starts_with("SELECT path") {
            ("path", OID_TEXT, vec![Bytes::from("00010001")])
        } else if sql.starts_with("SELECT") {
            ("name", OID_TEXT, vec![Bytes::from("x")])
        } else if sql.contains("RETURNING") {
            let id = if sql.starts_with("UPDATE") { last_number()? } else { 1 + self.inserted.fetch_add(1, Ordering::Relaxed) };
            ("id", self.key_oid, vec![encoded(id, self.key_oid, format)])
        } else {
            return None;
        };
        let columns = RowDescription::from_fields(vec![FieldDescriptor {
            name: name.to_owned(),
            table_oid: 1,
            col_attr_num: 1,
            type_oid: oid,
            type_size: -1,
            type_modifier: -1,
            format_code: 0,
        }]);
        let rows = values
            .into_iter()
            .map(|value: Bytes| {
                let mut row = BytesMut::new();
                row.put_i16(1);
                row.put_i32(value.len() as i32);
                row.put_slice(&value);
                row.freeze()
            })
            .collect();
        Some((columns, rows))
    }

    fn param_oids(&self, sql: &str) -> Vec<u32> {
        if sql.contains("$1") { vec![self.key_oid] } else { Vec::new() }
    }

    async fn serve(self: Arc<Self>, mut stream: TcpStream, traffic: Arc<Mutex<Traffic>>) {
        let len = stream.read_i32().await.unwrap();
        let mut startup = vec![0; len as usize - 4];
        stream.read_exact(&mut startup).await.unwrap();
        let mut hello = BytesMut::new();
        encode_raw_frame(b'R', &[0, 0, 0, 0], &mut hello);
        encode_ready_for_query(b'I', &mut hello);
        stream.write_all(&hello).await.unwrap();

        let mut buf = BytesMut::new();
        let mut statements: HashMap<String, String> = HashMap::new();
        // Portal -> SQL, result format, rows sent.
        let mut portals: HashMap<String, (String, i16, usize)> = HashMap::new();
        let mut status = b'I';
        let mut failed = false;
        let transaction = |sql: &str, status: u8| match sql {
            "BEGIN" => b'T',
            "COMMIT" | "ROLLBACK" => b'I',
            _ => status,
        };
        while let Ok(Some(frame)) = read_raw_frame(&mut stream, &mut buf).await {
            let mut got = BytesMut::new();
            frame.encode_into(&mut got);
            traffic.lock().unwrap().server_got.extend_from_slice(&got);
            let mut out = BytesMut::new();
            match FrontendMsg::parse(&frame).unwrap() {
                FrontendMsg::Sync => {
                    failed = false;
                    if status == b'I' {
                        portals.clear();
                    }
                    encode_ready_for_query(status, &mut out);
                }
                _ if failed => {}
                FrontendMsg::Query { sql } => {
                    status = transaction(&sql, status);
                    let rows = self.run(&sql, 0).map_or(0, |(columns, rows)| {
                        encode_row_description_with_formats(&columns, &[0], &mut out);
                        rows.iter().for_each(|row| encode_data_row(row, &mut out));
                        rows.len()
                    });
                    encode_command_complete_select(rows, &mut out);
                    encode_ready_for_query(status, &mut out);
                }
                FrontendMsg::Parse { query, .. } if query.contains("missing") => {
                    failed = true;
                    encode_error_response("ERROR", "42P01", "relation \"missing\" does not exist", &mut out);
                }
                FrontendMsg::Parse { stmt_name, query, .. } => {
                    statements.insert(stmt_name, query);
                    encode_parse_complete(&mut out);
                }
                FrontendMsg::Bind { portal_name, stmt_name, result_formats, .. } => {
                    let sql = statements[&stmt_name].clone();
                    portals.insert(portal_name, (sql, resolve_format_code(&result_formats, 0), 0));
                    encode_bind_complete(&mut out);
                }
                FrontendMsg::Describe { kind, name } => {
                    let (sql, format) = if kind == b'S' {
                        encode_parameter_description(&self.param_oids(&statements[&name]), &mut out);
                        (&statements[&name], 0)
                    } else {
                        (&portals[&name].0, portals[&name].1)
                    };
                    // Never `run` an INSERT to describe it.
                    match self.run(&sql.replace("INSERT", "UPDATE 0"), format) {
                        Some((columns, _)) => encode_row_description_with_formats(&columns, &[format], &mut out),
                        None => encode_no_data(&mut out),
                    }
                }
                FrontendMsg::Execute { portal_name, max_rows } => {
                    let (sql, format, sent) = portals.get_mut(&portal_name).unwrap();
                    status = transaction(sql, status);
                    let rows = self.run(sql, *format).map_or(Vec::new(), |(_, rows)| rows);
                    let limit = if max_rows == 0 { usize::MAX } else { max_rows as usize };
                    let page: Vec<_> = rows.iter().skip(*sent).take(limit).collect();
                    *sent += page.len();
                    page.iter().for_each(|row| encode_data_row(row, &mut out));
                    if page.len() == limit {
                        encode_raw_frame(b's', &[], &mut out);
                    } else {
                        encode_command_complete_select(page.len(), &mut out);
                    }
                }
                FrontendMsg::Close { kind, name } => {
                    if kind == b'S' {
                        statements.remove(&name);
                    } else {
                        portals.remove(&name);
                    }
                    encode_close_complete(&mut out);
                }
                FrontendMsg::Flush | FrontendMsg::Other { .. } => {}
                FrontendMsg::Terminate => return,
            }
            traffic.lock().unwrap().server_sent.extend_from_slice(&out);
            if stream.write_all(&out).await.is_err() {
                return;
            }
        }
    }
}

struct Gate {
    addr: SocketAddr,
    telemetry: Arc<Telemetry>,
    safety: Arc<SafetyLog>,
    traffic: Arc<Mutex<Traffic>>,
    key_oid: u32,
}

impl Gate {
    async fn start(key_oid: u32, lists: &[(&'static str, &[i64])]) -> Self {
        Self::start_as(ProxyMode::Audit, key_oid, lists).await
    }

    async fn start_as(mode: ProxyMode, key_oid: u32, lists: &[(&'static str, &[i64])]) -> Self {
        let postgres = Arc::new(Postgres {
            key_oid,
            lists: lists.iter().map(|(sql, ids)| (*sql, ids.to_vec())).collect(),
            inserted: AtomicI64::new(0),
            taken: AtomicI64::new(0),
        });
        let traffic = Arc::new(Mutex::new(Traffic::default()));
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let seen = traffic.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = upstream.accept().await {
                tokio::spawn(postgres.clone().serve(stream, seen.clone()));
            }
        });

        let safety = SafetyLog::new(SafetyPolicy {
            max_unbounded_rows: 0,
            block_unsafe_ddl: false,
            require_lock_timeout: false,
            find_loops: true,
            redact_literals: true,
        });
        let telemetry = Arc::new(Telemetry::redacted(mode));
        // Like `ci-gate`, but a test machine that stalls must not end a loop.
        let window = Duration::from_secs(60);
        let config = EngineConfig {
            upstream_addr,
            mode,
            isolation: IsolationPolicy::Burst,
            burst_gap: window,
            micro_buffer_ttl: window,
            sim_rtt: Duration::ZERO,
            upstream_tls: UpstreamTlsConfig::disabled(),
            frontend_tls: None,
            pgbouncer_compat: false,
            inline_limit_max: 0,
            safety: Some(safety.clone()),
            pool: Some(PoolIndex::new(window)),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counted = telemetry.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_client_connection(stream, config.clone(), counted.clone()));
            }
        });
        Self { addr, telemetry, safety, traffic, key_oid }
    }

    async fn connect(&self) -> Client {
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        let params = b"\0\x03\0\0user\0app\0database\0app\0\0";
        stream.write_i32(4 + params.len() as i32).await.unwrap();
        stream.write_all(params).await.unwrap();
        let mut client =
            Client { stream, buf: BytesMut::new(), traffic: Arc::default(), key_oid: self.key_oid };
        client.answers(b"Z", 1).await;
        client.traffic = self.traffic.clone();
        client
    }

    /// The exit code, and `parent.column -> child.column` with the number of children for each N+1.
    fn finish(&self) -> (i32, Vec<(String, u64)>) {
        let traffic = self.traffic.lock().unwrap();
        assert!(traffic.client_sent == traffic.server_got, "the server must get what the client sent");
        assert!(traffic.server_sent == traffic.client_got, "the client must get what the server sent");
        let audit = AuditReport::build(
            &self.telemetry.snapshot(),
            1.0,
            "postgres",
            &LicenseStatus::Community,
            &CostAssumptions::default(),
        );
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
        let report = CiGateReport::evaluate(audit, policy, Vec::new(), Some(0), String::new(), self.safety.findings());
        let chains = report.audit.chains.iter().map(|c| {
            // One query, then one for each batch: never more saved than there are lookups.
            assert!(c.queries_eliminated + 2 <= c.observed_child_queries, "{c:?}");
            (c.join_key.clone(), c.observed_child_queries)
        });
        (report.exit_code, chains.collect())
    }

    fn assert_passes(&self, what: &str) {
        assert_eq!(self.finish(), (0, Vec::new()), "{what}");
    }

    fn assert_fails(&self, chain: &str, children: u64, what: &str) {
        assert_eq!(self.finish(), (EXIT_POLICY_VIOLATION, vec![(chain.to_owned(), children)]), "{what}");
    }
}

struct Client {
    stream: TcpStream,
    buf: BytesMut,
    traffic: Arc<Mutex<Traffic>>,
    key_oid: u32,
}

impl Client {
    async fn send(&mut self, frames: &[u8]) {
        self.traffic.lock().unwrap().client_sent.extend_from_slice(frames);
        self.stream.write_all(frames).await.unwrap();
    }

    /// Reads until `count` frames with one of these tags have arrived.
    async fn answers(&mut self, tags: &[u8], mut count: usize) -> Vec<RawFrame> {
        let mut frames = Vec::new();
        while count > 0 {
            let frame = tokio::time::timeout(Duration::from_secs(20), read_raw_frame(&mut self.stream, &mut self.buf))
                .await
                .expect("an answer")
                .unwrap()
                .expect("an open connection");
            let mut raw = BytesMut::new();
            frame.encode_into(&mut raw);
            self.traffic.lock().unwrap().client_got.extend_from_slice(&raw);
            count -= usize::from(tags.contains(&frame.tag));
            frames.push(frame);
        }
        frames
    }

    async fn simple(&mut self, sql: &str) {
        let mut out = BytesMut::new();
        encode_simple_query(sql, &mut out);
        self.send(&out).await;
        self.answers(b"Z", 1).await;
    }

    async fn run(&mut self, flight: &BytesMut) {
        self.send(flight).await;
        self.answers(b"Z", 1).await;
    }

    fn bind(&self, statement: &str, key: Option<i64>, format: i16, out: &mut BytesMut) {
        let params: Vec<_> = key.iter().map(|&key| Some(encoded(key, self.key_oid, format))).collect();
        encode_bind("", statement, &[format], &params, &[format], out);
    }

    /// What most drivers send for a query that they don't cache. Binary parameters need a declared
    /// type, because the driver has to know it.
    fn unnamed(&self, sql: &str, key: Option<i64>, format: i16) -> BytesMut {
        let mut out = BytesMut::new();
        let declared: &[u32] = if format == 1 && key.is_some() { &[self.key_oid] } else { &[] };
        encode_parse("", sql, declared, &mut out);
        self.bind("", key, format, &mut out);
        encode_describe(b'P', "", &mut out);
        encode_execute("", 0, &mut out);
        encode_sync(&mut out);
        out
    }

    /// `postgres@4` with `prepare: false`: type 0 means unknown, and it asks for the description along
    /// with the rows.
    fn described(&self, sql: &str, key: Option<i64>) -> BytesMut {
        let mut out = BytesMut::new();
        encode_parse("", sql, if key.is_some() { &[0] } else { &[] }, &mut out);
        encode_describe(b'S', "", &mut out);
        self.bind("", key, 0, &mut out);
        encode_execute("", 0, &mut out);
        encode_sync(&mut out);
        out
    }

    /// `asyncpg` with `statement_cache_size=0`: it asks for the types first, and may then prepare the
    /// same statement again.
    async fn introspected(&mut self, name: &str, sql: &str, key: Option<i64>, parses_again: bool, max_rows: i32) {
        let mut out = BytesMut::new();
        encode_parse(name, sql, &[], &mut out);
        encode_describe(b'S', name, &mut out);
        encode_raw_frame(b'H', &[], &mut out);
        self.send(&out).await;
        self.answers(b"Tn", 1).await;

        out.clear();
        if parses_again {
            encode_parse(name, sql, &[], &mut out);
        }
        self.bind(name, key, 1, &mut out);
        encode_execute("", max_rows, &mut out);
        encode_close(b'S', name, &mut out);
        encode_sync(&mut out);
        self.run(&out).await;
    }
}

const PROJECTS: &str = "SELECT id FROM projects";
const TASKS: &str = "SELECT name FROM tasks WHERE project_id = $1";
const FIXED_TASKS: &str = "SELECT name FROM tasks WHERE project_id = ANY($1)";
const TEN: &[i64] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
const PROJECT_TASKS: &str = "projects.id -> tasks.project_id";
const TYPES: [u32; 3] = [OID_INT4, OID_INT8, OID_UUID];

#[tokio::test]
async fn ids_that_a_test_inserted_do_not_come_from_an_older_result() {
    // Healthchecks on a fresh database: `django_content_type` and `api_check` both count from 1.
    let lists: &[(&str, &[i64])] = &[("SELECT id FROM table_a", &[1, 2, 3, 4]), ("SELECT id FROM table_b", &[1, 2, 3, 4, 5])];
    let gate = Gate::start(OID_INT4, lists).await;
    let mut db = gate.connect().await;
    db.simple("SELECT id FROM table_a").await;
    for id in 1..=5 {
        db.simple("INSERT INTO table_b (name) VALUES ('x') RETURNING id").await;
        db.simple(&format!("SELECT name FROM table_c WHERE b_id = {id}")).await;
    }
    gate.assert_passes("simple protocol");

    // The same through the extended protocol, and on two connections.
    for format in [0, 1] {
        let gate = Gate::start(OID_INT8, lists).await;
        let (mut db, mut other) = (gate.connect().await, gate.connect().await);
        db.run(&db.unnamed("SELECT id FROM table_a", None, format)).await;
        for id in 1..=5 {
            other.run(&other.unnamed("INSERT INTO table_b (name) VALUES ('x') RETURNING id", None, format)).await;
            db.run(&db.unnamed("SELECT name FROM table_c WHERE b_id = $1", Some(id), format)).await;
        }
        gate.assert_passes("extended protocol");
    }
}

#[tokio::test]
async fn a_list_that_is_read_after_the_inserts_is_a_parent() {
    let gate = Gate::start(OID_INT4, &[("SELECT id FROM table_a", &[1, 2, 3, 4]), ("SELECT id FROM table_b", &[1, 2, 3, 4])]).await;
    let mut db = gate.connect().await;
    db.simple("SELECT id FROM table_a").await;
    for _ in 1..=4 {
        db.simple("INSERT INTO table_b (name) VALUES ('x') RETURNING id").await;
    }
    db.simple("SELECT id FROM table_b").await;
    for id in 1..=4 {
        db.simple(&format!("SELECT name FROM table_c WHERE b_id = {id}")).await;
    }
    gate.assert_fails("table_b.id -> table_c.b_id", 4, "setup, then the loop");
}

#[tokio::test]
async fn writes_in_a_loop_do_not_hide_it() {
    for write in [
        "INSERT INTO orders (user_id) VALUES (1) RETURNING id",
        "UPDATE users SET seen = now() WHERE id = KEY RETURNING id",
        "UPDATE users SET seen = now() WHERE id = KEY",
        "INSERT INTO orders (user_id) VALUES (1)",
    ] {
        let gate = Gate::start(OID_INT4, &[("SELECT id FROM users", &[1, 2, 3, 4])]).await;
        let mut db = gate.connect().await;
        db.simple("SELECT id FROM users").await;
        for id in 1..=4 {
            db.simple(&write.replace("KEY", &id.to_string())).await;
            db.simple(&format!("SELECT name FROM profiles WHERE user_id = {id}")).await;
        }
        gate.assert_fails("users.id -> profiles.user_id", 4, write);
    }
}

#[tokio::test]
async fn unparseable_parent_feeds_audit_but_never_the_active_proxy() {
    // Django's `project_id__in=qs1.union(qs2)`, which the SQL parser cannot read.
    let union = r#"SELECT "api_check"."id" FROM "api_check" WHERE "api_check"."project_id" IN ((SELECT "U0"."id" FROM "accounts_project" "U0" WHERE "U0"."owner_id" = 1) UNION (SELECT "U0"."project_id" FROM "accounts_member" "U0" WHERE "U0"."user_id" = 1))"#;
    for mode in [ProxyMode::Audit, ProxyMode::Proxy] {
        let gate = Gate::start_as(mode, OID_INT4, &[(union, &[5, 6, 7])]).await;
        let mut db = gate.connect().await;
        db.simple(union).await;
        for id in 5..=7 {
            db.simple(&format!("SELECT name FROM api_ping WHERE owner_id = {id}")).await;
        }
        match mode {
            ProxyMode::Audit => gate.assert_fails("api_check.id -> api_ping.owner_id", 3, "audit"),
            // `finish` also makes sure that the server got the queries as they were.
            ProxyMode::Proxy => gate.assert_passes("proxy"),
        }
    }
}

#[tokio::test]
async fn a_schema_change_ends_older_results() {
    for (statement, elsewhere, ends) in [
        ("CREATE TABLE table_b (id serial)", false, true),
        ("CREATE TABLE table_b (id serial)", true, true),
        ("ALTER TABLE table_b ADD name text", true, true),
        ("DROP TABLE table_b", true, true),
        ("TRUNCATE table_a RESTART IDENTITY", false, true),
        ("TRUNCATE table_a RESTART IDENTITY", true, true),
        ("CREATE TEMP TABLE scratch (id int)", false, false),
        ("CREATE TEMPORARY TABLE scratch (id int)", true, false),
    ] {
        let gate = Gate::start(OID_INT4, &[("SELECT id FROM table_a", &[1, 2, 3, 4])]).await;
        let (mut db, mut other) = (gate.connect().await, gate.connect().await);
        db.simple("SELECT id FROM table_a").await;
        if elsewhere { &mut other } else { &mut db }.simple(statement).await;
        for id in 1..=4 {
            db.simple(&format!("SELECT name FROM table_c WHERE a_id = {id}")).await;
        }
        let what = format!("{statement} elsewhere={elsewhere}");
        if ends {
            gate.assert_passes(&what);
        } else {
            gate.assert_fails("table_a.id -> table_c.a_id", 4, &what);
        }
    }
}

#[tokio::test]
async fn unnamed_statements_keep_their_lineage() {
    let flights: [(&str, fn(&Client, &str, Option<i64>) -> BytesMut); 3] = [
        ("text", |db, sql, key| db.unnamed(sql, key, 0)),
        ("binary", |db, sql, key| db.unnamed(sql, key, 1)),
        ("described", |db, sql, key| db.described(sql, key)),
    ];
    for key_oid in TYPES {
        for (name, flight) in flights {
            for pipelined in [false, true] {
                let what = format!("type {key_oid}, {name}, pipelined={pipelined}");
                let gate = Gate::start(key_oid, &[(PROJECTS, TEN)]).await;
                let mut db = gate.connect().await;
                db.run(&flight(&db, PROJECTS, None)).await;
                let children: Vec<_> = TEN.iter().map(|&id| flight(&db, TASKS, Some(id))).collect();
                if pipelined {
                    db.send(&children.concat()).await;
                    db.answers(b"Z", TEN.len()).await;
                } else {
                    for child in &children {
                        db.run(child).await;
                    }
                }
                gate.assert_fails(PROJECT_TASKS, 10, &what);

                let gate = Gate::start(key_oid, &[(PROJECTS, TEN)]).await;
                let mut db = gate.connect().await;
                db.run(&flight(&db, PROJECTS, None)).await;
                db.run(&flight(&db, FIXED_TASKS, Some(1))).await;
                gate.assert_passes(&what);
            }
        }
    }
}

#[tokio::test]
async fn uncached_statements_keep_their_lineage() {
    for key_oid in TYPES {
        // `max_rows` is what `asyncpg.fetchrow()` sets: one row is enough.
        for (name, parses_again, max_rows) in [("", true, 0), ("", false, 0), ("s1", false, 0), ("", true, 1)] {
            let what = format!("type {key_oid}, name {name:?}, parses_again={parses_again}, max_rows={max_rows}");
            let gate = Gate::start(key_oid, &[(PROJECTS, TEN)]).await;
            let mut db = gate.connect().await;
            db.introspected(name, PROJECTS, None, parses_again, 0).await;
            for &id in TEN {
                db.introspected(name, TASKS, Some(id), parses_again, max_rows).await;
            }
            gate.assert_fails(PROJECT_TASKS, 10, &what);

            let gate = Gate::start(key_oid, &[(PROJECTS, TEN)]).await;
            let mut db = gate.connect().await;
            db.introspected(name, PROJECTS, None, parses_again, 0).await;
            db.introspected(name, FIXED_TASKS, Some(1), parses_again, max_rows).await;
            gate.assert_passes(&what);
        }
    }
}

#[tokio::test]
async fn queries_that_share_a_flight_keep_their_own_statements() {
    let gate = Gate::start(OID_INT4, &[(PROJECTS, TEN)]).await;
    let mut db = gate.connect().await;
    // As pgjdbc opens a transaction. Both statements have the same name, and are closed at once.
    let mut flight = BytesMut::new();
    encode_parse("", "BEGIN", &[], &mut flight);
    db.bind("", None, 0, &mut flight);
    encode_execute("", 0, &mut flight);
    encode_parse("", PROJECTS, &[], &mut flight);
    db.bind("", None, 0, &mut flight);
    encode_describe(b'P', "", &mut flight);
    encode_execute("", 0, &mut flight);
    encode_close(b'S', "", &mut flight);
    encode_parse("child", TASKS, &[OID_INT4], &mut flight);
    encode_sync(&mut flight);
    db.run(&flight).await;
    for &id in TEN {
        let mut flight = BytesMut::new();
        db.bind("child", Some(id), 1, &mut flight);
        encode_execute("", 0, &mut flight);
        encode_sync(&mut flight);
        db.run(&flight).await;
    }
    gate.assert_fails(PROJECT_TASKS, 10, "one flight");
}

#[tokio::test]
async fn an_error_leaves_the_statements_as_they_were() {
    let gate = Gate::start(OID_INT4, &[(PROJECTS, TEN)]).await;
    let mut db = gate.connect().await;
    db.run(&db.unnamed(PROJECTS, None, 0)).await;
    let mut parse = BytesMut::new();
    encode_parse("child", TASKS, &[OID_INT4], &mut parse);
    encode_sync(&mut parse);
    db.run(&parse).await;
    for &id in TEN {
        // PostgreSQL ignores the second `Parse` and the `Close`, because the first one fails.
        let mut flight = BytesMut::new();
        encode_parse("other", "SELECT id FROM missing", &[], &mut flight);
        encode_close(b'S', "child", &mut flight);
        encode_parse("child", "SELECT 1", &[], &mut flight);
        if id % 2 == 0 {
            encode_sync(&mut flight);
            db.run(&flight).await;
        } else {
            encode_raw_frame(b'H', &[], &mut flight);
            db.send(&flight).await;
            db.answers(b"E", 1).await;
            let mut ignored = BytesMut::new();
            encode_execute("", 0, &mut ignored);
            encode_sync(&mut ignored);
            db.run(&ignored).await;
        }
        let mut flight = BytesMut::new();
        db.bind("child", Some(id), 1, &mut flight);
        encode_execute("", 0, &mut flight);
        encode_sync(&mut flight);
        db.run(&flight).await;
    }
    gate.assert_fails(PROJECT_TASKS, 10, "errors between the lookups");
}

#[tokio::test]
async fn reading_the_same_rows_again_is_no_n_plus_one() {
    let entries = "SELECT id FROM entries WHERE id IN (101, 102)";
    let gate = Gate::start(OID_INT4, &[(entries, &[101, 102])]).await;
    let mut db = gate.connect().await;
    // Wagtail reads one page by its path, Miniflux the enclosures of two entries.
    db.simple("SELECT path FROM pages WHERE path = '00010001' LIMIT 1").await;
    for _ in 0..20 {
        db.simple("SELECT path FROM pages WHERE path = '00010001'").await;
    }
    db.simple(entries).await;
    for i in 0..20 {
        db.simple(&format!("SELECT name FROM enclosures WHERE entry_id = {}", 101 + i % 2)).await;
    }
    // In several loops too.
    for _ in 0..3 {
        db.simple("BEGIN").await;
        db.simple(entries).await;
        for id in [101, 102, 101] {
            db.simple(&format!("SELECT name FROM enclosures WHERE entry_id = {id}")).await;
        }
        db.simple("ROLLBACK").await;
    }
    gate.assert_passes("one and two rows");

    // One lookup, a rollback, and then two more rows of a longer list, one of them many times.
    let gate = Gate::start(OID_INT4, &[(entries, &[101, 102, 103])]).await;
    let mut db = gate.connect().await;
    db.simple(entries).await;
    for loop_keys in [vec![101], [vec![102], vec![103; 16]].concat(), [vec![101], vec![102; 16]].concat()] {
        for id in loop_keys {
            db.simple(&format!("SELECT name FROM enclosures WHERE entry_id = {id}")).await;
        }
        db.simple("BEGIN").await;
        db.simple("ROLLBACK").await;
    }
    gate.assert_passes("never three rows in one loop");
}

#[tokio::test]
async fn a_query_that_returns_its_own_key_is_no_new_list() {
    let gate = Gate::start(OID_INT4, &[("SELECT id FROM accounts", &[1, 2, 3, 4, 5])]).await;
    let mut db = gate.connect().await;
    db.simple("SELECT id FROM accounts").await;
    for id in [1, 2, 3, 4, 5].repeat(4) {
        db.simple(&format!("SELECT id FROM accounts WHERE id = {id}")).await;
    }
    gate.assert_fails("accounts.id -> accounts.id", 5, "four passes over the same rows");
}

#[tokio::test]
async fn three_rows_are_enough_for_an_n_plus_one() {
    let entries = "SELECT id FROM entries WHERE id IN (101, 102, 103)";
    for repeats in [1, 5] {
        for loops in [1, 3] {
            let gate = Gate::start(OID_INT4, &[(entries, &[101, 102, 103])]).await;
            let mut db = gate.connect().await;
            for _ in 0..loops {
                db.simple("BEGIN").await;
                db.simple(entries).await;
                for id in [101, 102, 103].repeat(repeats) {
                    db.simple(&format!("SELECT name FROM enclosures WHERE entry_id = {id}")).await;
                }
                db.simple("ROLLBACK").await;
            }
            let what = format!("{repeats} repeats, {loops} loops");
            gate.assert_fails("entries.id -> enclosures.entry_id", 3 * loops, &what);
        }
    }
}

/// Runs each parent query and a child query for the row it returns: 101, 102 and 103.
async fn one_row_parents(lists: &[(&'static str, &[i64])], first: &str, parents: [&str; 3], interleaved: bool) -> Gate {
    let gate = Gate::start(OID_INT4, lists).await;
    let mut db = gate.connect().await;
    db.simple(first).await;
    let child = |id| format!("SELECT name FROM enclosures WHERE entry_id = {id}");
    for (sql, id) in parents.iter().zip(101..) {
        db.simple(sql).await;
        if interleaved {
            db.simple(&child(id)).await;
        }
    }
    for id in (101..=103).filter(|_| !interleaved) {
        db.simple(&child(id)).await;
    }
    gate
}

#[tokio::test]
async fn separate_one_row_results_are_no_list() {
    const NEWEST: &str = "SELECT id FROM entries WHERE state = 'new' LIMIT 1";
    const QUEUE: &str = "SELECT id FROM entries WHERE queue_id = 7 LIMIT 1";
    let rows: &[i64] = &[101, 102, 103];
    for (first, sql) in [
        ("SELECT 1", NEWEST),
        // Here the engine knows where the 7 comes from, and keeps the rows of the three queries together.
        ("SELECT id FROM queues WHERE id IN (7)", QUEUE),
        ("SELECT id FROM queues", QUEUE),
    ] {
        for interleaved in [true, false] {
            let lists = [("SELECT id FROM queues WHERE id IN (7)", [7].as_slice()), ("SELECT id FROM queues", &[6, 7, 8]), (sql, rows)];
            let gate = one_row_parents(&lists, first, [sql; 3], interleaved).await;
            gate.assert_passes(&format!("{first}; {sql}, interleaved={interleaved}"));
        }
    }

    let list = "SELECT id FROM entries";
    let gate = one_row_parents(&[(list, rows)], list, ["SELECT 1"; 3], false).await;
    gate.assert_fails("entries.id -> enclosures.entry_id", 3, "one result with the same three rows");
}

#[tokio::test]
async fn one_row_for_each_row_of_a_list_is_a_list() {
    let users: &[i64] = &[1, 2, 3];
    let lists = [
        ("SELECT id FROM users", users),
        ("SELECT id FROM entries WHERE user_id = 1 LIMIT 1", &[101]),
        ("SELECT id FROM entries WHERE user_id = 2 LIMIT 1", &[102]),
        ("SELECT id FROM entries WHERE user_id = 3 LIMIT 1", &[103]),
    ];
    for interleaved in [true, false] {
        let gate = one_row_parents(&lists, lists[0].0, [lists[1].0, lists[2].0, lists[3].0], interleaved).await;
        let (code, mut chains) = gate.finish();
        chains.sort();
        let expected = [("entries.id -> enclosures.entry_id".to_owned(), 3), ("users.id -> entries.user_id".to_owned(), 3)];
        assert_eq!((code, chains), (EXIT_POLICY_VIOLATION, expected.to_vec()), "interleaved={interleaved}");
    }
}

#[tokio::test]
async fn a_list_below_a_single_row_is_a_parent() {
    let gate = Gate::start(OID_INT4, &[("SELECT id FROM users WHERE id IN (7)", &[7]), ("SELECT id FROM entries WHERE user_id = 7", &[101, 102, 103])]).await;
    let mut db = gate.connect().await;
    db.simple("SELECT id FROM users WHERE id IN (7)").await;
    db.simple("SELECT id FROM entries WHERE user_id = 7").await;
    for id in 101..=103 {
        db.simple(&format!("SELECT name FROM enclosures WHERE entry_id = {id}")).await;
    }
    gate.assert_fails("entries.id -> enclosures.entry_id", 3, "the entries of one user");
}
