use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use rowtrap_ast::{
    AnalyzedSelect, CandidateSlot, MAX_INLINE_LIMIT, PlanHygieneAction, SlotBinding,
    FailClosedReason, StatementAnalysis, Usage, analyze_sql_cached, try_lookup_simple_eq_int_cached,
};
use rowtrap_wire::{
    CompactKey, FrontendMsg, KeyFamily, MAX_CANDIDATE_KEY_BYTES, PgStream, RawFrame,
    RowDescription, StartupPacket, UpstreamTlsConfig, WireError, decode_typed_compact,
    decode_typed_compact_slice, decode_untyped_compact_candidates, encode_bind,
    encode_bind_complete, encode_close, encode_close_complete, encode_command_complete_select,
    encode_data_row, encode_describe, encode_error_response, encode_execute, encode_no_data, encode_parameter_description,
    encode_parse, encode_parse_complete, encode_pg_compact_array, encode_raw_frame,
    encode_ready_for_query, encode_row_description, encode_row_description_with_formats,
    encode_simple_query, encode_sync, parse_error_sqlstate, parse_i64_ascii,
    parse_parameter_description, parse_uuid_ascii_to_bytes, read_raw_frame, read_startup_packet,
    resolve_format_code, strip_first_column_from_datarow,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::buffer::{
    BufferKey, DEFAULT_MAX_BUFFER_BYTES, MicroBuffer, RESULT_FMT_ALL_TEXT, compute_result_format_tag, hash_non_target_params,
};
use crate::lineage::{MAX_LINEAGE_ROWS_PER_SOURCE, MissedSlotQuery, WaterfallDetector};
use crate::origin::{Origin, split_comments};
use crate::pool::{Observed, OwnMatch, PendingLookup, PoolCandidate, PoolIndex, PoolLookup, PoolMember, PoolScope};
use crate::safety::SafetyLog;
use crate::telemetry::{
    ChainBatchEvent, ChainChild, ChainId, IsolationPolicy, ProxyMode, Telemetry, chain_parent_key,
};

const INTERNAL_BATCH_PORTAL: &str = "__rowtrap_bp";
/// Per-connection cap on `LIMIT`-specialized backend batch statements (`__rowtrap_b_*_l<n>`).
/// Least-recently-used statements beyond the cap are closed upstream on the next batch round trip.
pub const MAX_LIMIT_SPECIALIZED_STMTS: usize = 32;
const COMPAT_SQL_CACHE_CAP: usize = 256;

#[derive(Clone)]
pub struct EngineConfig {
    pub upstream_addr: SocketAddr,
    pub mode: ProxyMode,
    pub isolation: IsolationPolicy,
    pub burst_gap: Duration,
    /// How long a prefetched key stays valid. The proxy bounds staleness with
    /// `DEFAULT_MICRO_BUFFER_TTL`; a passive tap serves no buffered rows, so it may wait longer.
    pub micro_buffer_ttl: Duration,
    pub sim_rtt: Duration,
    pub upstream_tls: UpstreamTlsConfig,
    pub frontend_tls: Option<TlsAcceptor>,
    /// `--pgbouncer-compat`: never create named backend prepared statements or portals; every
    /// batch round trip uses unnamed `Parse("") -> Bind -> Execute -> Sync`, so Rowtrap works in
    /// front of stateless transaction poolers (PgBouncer < 1.21 / RDS Proxy transaction mode).
    pub pgbouncer_compat: bool,
    /// Largest `LIMIT $N` value inlined into specialized batch statements (`0` disables;
    /// capped at `rowtrap_ast::MAX_INLINE_LIMIT`).
    pub inline_limit_max: i64,
    /// Passive production-safety checks (`ci-gate` only).
    pub safety: Option<Arc<SafetyLog>>,
    /// Finds N+1s spread over several connections (`ci-gate` and `audit`; ignored in proxy mode).
    pub pool: Option<Arc<PoolIndex>>,
}

#[derive(Debug, Clone)]
struct TrackedStatement {
    name: String,
    /// As the client sent it. Whatever goes to the server is made from this.
    sql_arc: Arc<str>,
    /// The same without comments in audit mode: what findings are matched and labelled by.
    label_sql: Arc<str>,
    /// The call site that a comment names (audit mode only).
    origin: Option<Arc<Origin>>,
    analysis: Arc<StatementAnalysis>,
    declared_param_oids: Vec<u32>,
    resolved_param_oids: Option<Vec<u32>>,
    row_desc: Option<Arc<RowDescription>>,
    synced_upstream: bool,
}

#[derive(Debug, Clone)]
struct TemplateMeta {
    row_desc: Arc<RowDescription>,
}

#[derive(Debug, Clone)]
struct DescribeMeta {
    param_oids: Vec<u32>,
    row_desc: Arc<RowDescription>,
}

struct ActiveConnectionGuard {
    telemetry: Arc<Telemetry>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.telemetry
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

struct BatchDispatchRequest<'a> {
    analyzed: &'a AnalyzedSelect,
    slot: &'a CandidateSlot,
    family: KeyFamily,
    batch_keys: &'a [CompactKey],
    other_params: &'a [(i16, Option<Bytes>)],
    other_param_oids: &'a [u32],
    client_result_formats: &'a [i16],
    expected_orig_row_desc: &'a RowDescription,
    parent_source_id: u64,
    chain_parent_key: u64,
}

struct SingleCacheCtx {
    template_hash: u64,
    parent_source_id: u64,
    key: CompactKey,
    non_target_hash: u64,
}

/// Audit mode: what the query that is running now belongs to.
#[derive(Default)]
struct RunningQuery {
    origin: Option<Arc<Origin>>,
    /// The chain this connection counted it in.
    chain: Option<ChainId>,
    /// The bursts that the pool counted it in.
    pooled: Vec<PendingLookup>,
    /// Its child templates, if it asked for the key of a known parent.
    lookups: Vec<u64>,
}

pub struct ConnectionSession {
    client: PgStream,
    upstream: PgStream,
    config: EngineConfig,
    telemetry: Arc<Telemetry>,
    client_buf: BytesMut,
    upstream_buf: BytesMut,
    write_buf: BytesMut,
    tx_status: u8,
    last_turn_completed_at: Option<Instant>,
    /// Something was written since the last new list of rows.
    written: bool,
    unnamed_stmt: Option<Arc<TrackedStatement>>,
    statements: HashMap<String, Arc<TrackedStatement>>,
    prepared_batch_stmts: HashSet<Arc<str>>,
    template_meta: HashMap<u64, TemplateMeta>,
    describe_cache: HashMap<u64, DescribeMeta>,
    micro_buffer: MicroBuffer,
    detector: WaterfallDetector,
    /// Local view of the global fail-open passthrough kill-switch (synced at each turn boundary).
    passthrough_active: bool,
    /// LRU order of `LIMIT`-specialized backend statement names (front = least recently used).
    limit_stmt_lru: VecDeque<Arc<str>>,
    /// Evicted backend statements awaiting a piggybacked `Close('S')` on the next batch.
    pending_stmt_closes: Vec<Arc<str>>,
    /// `--pgbouncer-compat` cache of specialized batch SQL keyed by logical statement name.
    compat_sql_cache: HashMap<Arc<str>, Arc<str>>,
    pool: Option<PoolMember>,
    running: RunningQuery,
}

pub async fn handle_client_connection(
    client_tcp: TcpStream,
    config: EngineConfig,
    telemetry: Arc<Telemetry>,
) -> Result<(), WireError> {
    let _ = client_tcp.set_nodelay(true);

    // 1. Startup negotiation (supports optional frontend TLS upgrade via SSLRequest -> 'S')
    let mut client_stream: Option<PgStream> = Some(PgStream::Plain(client_tcp));

    let mut tls_refused = false;
    let (startup_raw, startup_params) = loop {
        let stream_ref = client_stream.as_mut().expect("client_stream active");
        match read_startup_packet(stream_ref).await? {
            None => {
                if tls_refused {
                    telemetry.tls_refused_disconnects.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(());
            }
            Some(StartupPacket::SslRequest) => {
                if !stream_ref.is_tls() {
                    if let Some(acceptor) = &config.frontend_tls {
                        let PgStream::Plain(mut raw_tcp) =
                            client_stream.take().expect("checked Plain")
                        else {
                            unreachable!()
                        };
                        raw_tcp.write_all(b"S").await?;
                        raw_tcp.flush().await?;
                        let tls_server = acceptor.accept(raw_tcp).await.map_err(|e| {
                            WireError::Protocol(format!("frontend TLS handshake failed: {e}"))
                        })?;
                        client_stream = Some(PgStream::ServerTls(Box::new(tls_server)));
                        continue;
                    }
                }
                tls_refused = true;
                stream_ref.write_all(b"N").await?;
                stream_ref.flush().await?;
            }
            Some(StartupPacket::GssEncRequest) => {
                stream_ref.write_all(b"N").await?;
                stream_ref.flush().await?;
            }
            Some(StartupPacket::CancelRequest { raw, .. }) => {
                let upstream_tcp = TcpStream::connect(config.upstream_addr).await?;
                let mut upstream = config.upstream_tls.connect_upstream(upstream_tcp).await?;
                upstream.write_all(&raw).await?;
                upstream.flush().await?;
                return Ok(());
            }
            Some(StartupPacket::StartupMessage { raw, params, .. }) => break (raw, params),
        }
    };

    let mut client = client_stream.expect("client_stream initialized");

    // 2. Connect upstream & optionally upgrade to TLS (`SSLRequest` -> `tokio-rustls`)
    let mut upstream = match connect_upstream(&config).await {
        Ok(upstream) => upstream,
        Err(e) => {
            let message = format!("Rowtrap could not connect to PostgreSQL: {e}{}", tls_hint(&e.to_string()));
            warn!("{message}");
            refuse_login(&mut client, "08001", &message).await;
            return Err(e);
        }
    };

    telemetry.total_connections.fetch_add(1, Ordering::Relaxed);
    telemetry.active_connections.fetch_add(1, Ordering::Relaxed);
    let _conn_guard = ActiveConnectionGuard {
        telemetry: telemetry.clone(),
    };

    // 3. Transparent auth passthrough (trust / cleartext / md5 / SCRAM-SHA-256) until ReadyForQuery ('Z')
    if !config.sim_rtt.is_zero() {
        precise_async_sleep(config.sim_rtt).await;
    }
    upstream.write_all(&startup_raw).await?;
    upstream.flush().await?;

    let mut client_buf = BytesMut::with_capacity(16 * 1024);
    let mut upstream_buf = BytesMut::with_capacity(64 * 1024);
    let initial_tx_status =
        relay_startup_handshake(&mut client, &mut upstream, &mut client_buf, &mut upstream_buf)
            .await?;

    let Some(tx_status) = initial_tx_status else {
        return Ok(());
    };

    if let Some(observer) = config.safety.as_ref().and_then(SafetyLog::observer) {
        client = client.observed(observer, &client_buf);
    }

    let pool = config
        .pool
        .as_ref()
        .filter(|_| config.mode == ProxyMode::Audit)
        .map(|index| index.connect(PoolScope::from_startup(&startup_params)));

    let micro_buffer = MicroBuffer::new(config.micro_buffer_ttl, DEFAULT_MAX_BUFFER_BYTES);
    let mut session = ConnectionSession {
        client,
        upstream,
        config,
        telemetry,
        client_buf,
        upstream_buf,
        write_buf: BytesMut::with_capacity(16 * 1024),
        tx_status,
        last_turn_completed_at: None,
        written: false,
        unnamed_stmt: None,
        statements: HashMap::with_capacity(32),
        prepared_batch_stmts: HashSet::with_capacity(16),
        template_meta: HashMap::with_capacity(32),
        describe_cache: HashMap::with_capacity(32),
        micro_buffer,
        detector: WaterfallDetector::new(),
        passthrough_active: false,
        limit_stmt_lru: VecDeque::with_capacity(MAX_LIMIT_SPECIALIZED_STMTS + 1),
        pending_stmt_closes: Vec::new(),
        compat_sql_cache: HashMap::new(),
        pool,
        running: RunningQuery::default(),
    };

    session.run_main_loop().await
}

async fn connect_upstream(config: &EngineConfig) -> Result<PgStream, WireError> {
    let tcp = TcpStream::connect(config.upstream_addr).await?;
    config.upstream_tls.connect_upstream(tcp).await
}

/// Which flag fixes a certificate that Rowtrap doesn't accept.
fn tls_hint(error: &str) -> &'static str {
    if error.contains("UnknownIssuer") {
        ". Pass the server's CA certificate with --upstream-ca"
    } else if error.contains("NotValidForName") || error.contains("not valid for name") {
        ". Pass the host name in the server's certificate with --upstream-sni"
    } else {
        ""
    }
}

/// Tells the client why it can't log in. Without this it only sees a closed connection.
async fn refuse_login(client: &mut PgStream, sqlstate: &str, message: &str) {
    let mut out = BytesMut::new();
    encode_error_response("FATAL", sqlstate, message, &mut out);
    let _ = client.write_all(&out).await;
    let _ = client.shutdown().await;
}

const AUTH_SASL: &[u8] = &10i32.to_be_bytes();

/// Removes the `-PLUS` mechanisms from an `AuthenticationSASL` message. They bind the login to the
/// TLS session, and a client that talks to Rowtrap in plaintext has none: libpq then has to refuse.
/// `None` if there is nothing to remove, or nothing would be left.
fn without_channel_binding(payload: &[u8]) -> Option<Vec<u8>> {
    let offered = payload.strip_prefix(AUTH_SASL)?;
    let names: Vec<&[u8]> = offered.split(|b| *b == 0).filter(|name| !name.is_empty()).collect();
    let kept: Vec<&[u8]> = names.iter().copied().filter(|name| !name.ends_with(b"-PLUS")).collect();
    if kept.is_empty() || kept.len() == names.len() {
        return None;
    }
    let mut out = AUTH_SASL.to_vec();
    for name in kept {
        out.extend_from_slice(name);
        out.push(0);
    }
    out.push(0);
    Some(out)
}

const CHANNEL_BINDING_HELP: &str = "SCRAM channel binding can't pass through Rowtrap, because Rowtrap ends the TLS \
connection. Add channel_binding=disable to the client's connection settings";

async fn relay_startup_handshake(
    client: &mut PgStream,
    upstream: &mut PgStream,
    client_buf: &mut BytesMut,
    upstream_buf: &mut BytesMut,
) -> Result<Option<u8>, WireError> {
    let mut out = BytesMut::with_capacity(1024);
    let mut sasl_offered = false;
    loop {
        tokio::select! {
            backend_res = read_raw_frame(upstream, upstream_buf) => {
                let Some(mut frame) = backend_res? else {
                    return Ok(None);
                };
                sasl_offered = frame.tag == b'R' && frame.payload.starts_with(AUTH_SASL);
                if sasl_offered && !client.is_tls() {
                    if let Some(payload) = without_channel_binding(&frame.payload) {
                        frame.payload = payload.into();
                    }
                }
                out.clear();
                frame.encode_into(&mut out);
                client.write_all(&out).await?;
                client.flush().await?;

                if frame.tag == b'Z' && !frame.payload.is_empty() {
                    return Ok(Some(frame.payload[0]));
                }
            }
            frontend_res = read_raw_frame(client, client_buf) => {
                let Some(frame) = frontend_res? else {
                    return Ok(None);
                };
                // The server would only say "SCRAM channel binding check failed".
                if sasl_offered && frame.tag == b'p' && frame.payload.starts_with(b"SCRAM-SHA-256-PLUS\0") {
                    warn!("{CHANNEL_BINDING_HELP}");
                    refuse_login(client, "28000", CHANNEL_BINDING_HELP).await;
                    return Ok(None);
                }
                out.clear();
                frame.encode_into(&mut out);
                upstream.write_all(&out).await?;
                upstream.flush().await?;
            }
        }
    }
}

struct ExtractedSlotCandidate<'a> {
    slot: &'a CandidateSlot,
    candidate_keys: [Option<CompactKey>; 3],
    candidate_len: usize,
    other_params: Vec<(i16, Option<Bytes>)>,
    other_param_oids: Vec<u32>,
    non_target_params_hash: u64,
}

impl<'a> ExtractedSlotCandidate<'a> {
    #[inline]
    fn keys_slice(&self) -> Vec<CompactKey> {
        let mut v = Vec::with_capacity(self.candidate_len);
        for i in 0..self.candidate_len {
            if let Some(k) = &self.candidate_keys[i] {
                v.push(k.clone());
            }
        }
        v
    }
}

enum BatchExecOutcome {
    Success(Vec<Bytes>),
    TransientRetryPassthrough,
    PermanentFallback,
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

/// Resolves a validated small positive `LIMIT` parameter for batch statement specialization.
/// Returns `(limit_value, position_in_other_params)`.
fn resolve_inline_limit(
    analyzed: &AnalyzedSelect,
    slot: &CandidateSlot,
    other_params: &[(i16, Option<Bytes>)],
    other_param_oids: &[u32],
) -> Option<(i64, usize)> {
    let limit_idx = analyzed.limit_param_index?;
    let pos = match slot.binding {
        SlotBinding::Placeholder { param_index } => {
            if param_index == limit_idx {
                return None;
            }
            if param_index < limit_idx {
                limit_idx.checked_sub(2)?
            } else {
                limit_idx.checked_sub(1)?
            }
        }
        SlotBinding::Literal(_) => limit_idx.checked_sub(1)?,
    };
    let (fmt, val) = other_params.get(pos)?;
    let raw = val.as_ref()?;
    let oid = other_param_oids.get(pos).copied().unwrap_or(0);
    if !matches!(oid, 0 | 20 | 21 | 23) {
        return None;
    }
    let n = match *fmt {
        0 => parse_i64_ascii(raw)?,
        1 => match raw.len() {
            2 => i64::from(i16::from_be_bytes([raw[0], raw[1]])),
            4 => i64::from(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
            8 => i64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            _ => return None,
        },
        _ => return None,
    };
    (1..=MAX_INLINE_LIMIT).contains(&n).then_some((n, pos))
}

impl ConnectionSession {
    /// Reads the next frontend frame while concurrently forwarding any unsolicited backend frames
    /// (`NotificationResponse 'A'`, `NoticeResponse 'N'`, `ParameterStatus 'S'`) in real time.
    async fn read_next_frontend_frame(&mut self) -> Result<Option<RawFrame>, WireError> {
        while !self.upstream_buf.is_empty() {
            let Some(bframe) = read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
            else {
                return Err(WireError::Protocol(
                    "upstream closed while draining unsolicited frame".to_owned(),
                ));
            };
            self.write_buf.clear();
            bframe.encode_into(&mut self.write_buf);
            self.client.write_all(&self.write_buf).await?;
            self.client.flush().await?;
        }

        if let Some(buffered_fe) = RawFrame::try_decode(&mut self.client_buf)? {
            return Ok(Some(buffered_fe));
        }

        loop {
            tokio::select! {
                biased;
                be_res = read_raw_frame(&mut self.upstream, &mut self.upstream_buf) => {
                    match be_res? {
                        Some(bframe) => {
                            self.write_buf.clear();
                            bframe.encode_into(&mut self.write_buf);
                            self.client.write_all(&self.write_buf).await?;
                            self.client.flush().await?;
                        }
                        None => {
                            return Err(WireError::Protocol(
                                "upstream closed while connection idle".to_owned(),
                            ));
                        }
                    }
                }
                fe_res = read_raw_frame(&mut self.client, &mut self.client_buf) => {
                    let fe_opt = fe_res?;
                    while !self.upstream_buf.is_empty() {
                        let Some(bframe) = read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
                        else {
                            return Err(WireError::Protocol(
                                "upstream closed mid-unsolicited frame".to_owned(),
                            ));
                        };
                        self.write_buf.clear();
                        bframe.encode_into(&mut self.write_buf);
                        self.client.write_all(&self.write_buf).await?;
                        self.client.flush().await?;
                    }
                    return Ok(fe_opt);
                }
            }
        }
    }

    async fn run_main_loop(&mut self) -> Result<(), WireError> {
        let mut turn_counter: u64 = 0;
        let telemetry = self.telemetry.clone();
        loop {
            let Some(first_frame) = self.read_next_frontend_frame().await? else {
                self.detector.close_all_open_windows();
                self.sync_ttl_and_demotion_telemetry();
                return Ok(());
            };

            // Graceful drain: in-flight turns finish; new turns are refused with 57P01 at a clean
            // ReadyForQuery boundary (exactly like PostgreSQL's own fast shutdown).
            if telemetry.control.draining() && first_frame.tag != b'X' {
                self.reject_turn_for_drain().await;
                return Ok(());
            }
            let _inflight = telemetry.control.turn_started();
            self.sync_passthrough_mode(telemetry.control.passthrough());
            if let Some(pool) = &self.pool {
                pool.next_turn();
            }

            // Zero-allocation fast paths for micro-buffer hits:
            // 1) `[Parse(""), Bind("", ""), Describe('P', "")?, Execute("", 0), Sync]`
            // 2) `[Bind("", stmt_name, $1), Describe('P', "")?, Execute("", 0), Sync]`
            // 3) `Query('Q')` with normalized `col = <int_literal>` template
            if (first_frame.tag == b'P'
                && self
                    .try_fast_unnamed_extended_hit(&first_frame, turn_counter)
                    .await?)
                || (first_frame.tag == b'B'
                    && self
                        .try_fast_bind_extended_hit(&first_frame, turn_counter)
                        .await?)
                || (first_frame.tag == b'Q'
                    && self
                        .try_fast_simple_query_hit(&first_frame, turn_counter)
                        .await?)
            {
                self.sync_ttl_and_demotion_telemetry();
                turn_counter = turn_counter.wrapping_add(1);
                continue;
            }

            let sample_time = (turn_counter & 15) == 0;
            turn_counter = turn_counter.wrapping_add(1);
            let t_dec = if sample_time { Some(Instant::now()) } else { None };
            let first_msg = FrontendMsg::parse(&first_frame)?;

            match first_msg {
                FrontendMsg::Terminate => {
                    self.detector.close_all_open_windows();
                    self.sync_ttl_and_demotion_telemetry();
                    self.write_buf.clear();
                    first_frame.encode_into(&mut self.write_buf);
                    let _ = self.upstream.write_all(&self.write_buf).await;
                    let _ = self.upstream.flush().await;
                    return Ok(());
                }
                FrontendMsg::Query { sql } => {
                    if let Some(t) = t_dec {
                        self.telemetry
                            .stage_frontend_decode_ns
                            .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
                    }
                    self.check_burst_gap_expiry();
                    self.handle_simple_query_turn(&first_frame, &sql).await?;
                    self.sync_ttl_and_demotion_telemetry();
                    self.last_turn_completed_at = Some(Instant::now());
                }
                FrontendMsg::Parse { .. }
                | FrontendMsg::Bind { .. }
                | FrontendMsg::Describe { .. }
                | FrontendMsg::Execute { .. }
                | FrontendMsg::Close { .. }
                | FrontendMsg::Flush
                | FrontendMsg::Sync => {
                    let mut pipeline = Vec::with_capacity(6);
                    pipeline.push((first_frame, first_msg));
                    while !matches!(
                        pipeline.last().map(|(_, m)| m),
                        Some(FrontendMsg::Sync | FrontendMsg::Flush)
                    ) {
                        let Some(next_frame) =
                            read_raw_frame(&mut self.client, &mut self.client_buf).await?
                        else {
                            return Ok(());
                        };
                        let next_msg = FrontendMsg::parse(&next_frame)?;
                        let is_term = matches!(next_msg, FrontendMsg::Terminate);
                        pipeline.push((next_frame, next_msg));
                        if is_term {
                            break;
                        }
                    }
                    if let Some(t) = t_dec {
                        self.telemetry
                            .stage_frontend_decode_ns
                            .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
                    }
                    self.check_burst_gap_expiry();
                    self.handle_extended_pipeline_turn(pipeline).await?;
                    self.sync_ttl_and_demotion_telemetry();
                    self.last_turn_completed_at = Some(Instant::now());
                }
                FrontendMsg::Other { .. } => {
                    self.apply_fail_closed_barriers(true, true, &PlanHygieneAction::None);
                    self.telemetry
                        .fail_closed_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.forward_raw_until_ready(&[first_frame]).await?;
                    self.sync_ttl_and_demotion_telemetry();
                    self.last_turn_completed_at = Some(Instant::now());
                }
            }
        }
    }

    /// Zero-allocation fast path for the ubiquitous `[Parse(""), Bind("", ""), Describe('P', "")?, Execute("", 0), Sync]`
    /// Extended Query pipeline when all frames arrived in one TCP read and hit the MVCC micro-buffer.
    /// Falls back (`Ok(false)`) with zero side effects if any condition is not met.
    async fn try_fast_unnamed_extended_hit(
        &mut self,
        p_frame: &RawFrame,
        turn_counter: u64,
    ) -> Result<bool, WireError> {
        if self.config.mode != ProxyMode::Proxy || !self.speculation_permitted() {
            return Ok(false);
        }
        // Side-effect-free burst-gap check: if gap expired, let general path flush & re-batch
        if self.config.isolation == IsolationPolicy::Burst && !self.config.burst_gap.is_zero() {
            if let Some(prev) = self.last_turn_completed_at {
                if prev.elapsed() > self.config.burst_gap {
                    return Ok(false);
                }
            }
        }

        let sample = (turn_counter & 15) == 0;
        let t0 = if sample { Some(Instant::now()) } else { None };

        // 1. Inspect Parse("") payload zero-copy
        let pp = &p_frame.payload;
        if pp.len() < 4 || pp[0] != 0 {
            return Ok(false); // Not unnamed statement ""
        }
        let Some(q_nul_rel) = pp[1..].iter().position(|&b| b == 0) else {
            return Ok(false);
        };
        let q_end = 1 + q_nul_rel;
        let Ok(query_str) = std::str::from_utf8(&pp[1..q_end]) else {
            return Ok(false);
        };
        let oids_pos = q_end + 1;
        if oids_pos + 2 > pp.len() {
            return Ok(false);
        }
        let num_oids = i16::from_be_bytes([pp[oids_pos], pp[oids_pos + 1]]);
        let decl_oid = match num_oids {
            0 => 0u32,
            1 => {
                if oids_pos + 6 > pp.len() {
                    return Ok(false);
                }
                u32::from_be_bytes([
                    pp[oids_pos + 2],
                    pp[oids_pos + 3],
                    pp[oids_pos + 4],
                    pp[oids_pos + 5],
                ])
            }
            _ => return Ok(false),
        };

        // 2a. Zero-allocation fast path for `[Parse(""), Describe('S', ""), Sync]` (stateless binary drivers like `pgx` `DescribeExec`)
        if self.client_buf.len() >= 12
            && &self.client_buf[..12] == b"D\x00\x00\x00\x06S\x00S\x00\x00\x00\x04"
        {
            let analysis = analyze_sql_cached(query_str, self.usage());
            if let StatementAnalysis::Eligible(el) = analysis.as_ref() {
                if let Some(dmeta) = self.describe_cache.get(&el.sql_hash).cloned() {
                    let oids_ok = match num_oids {
                        0 => true,
                        1 => {
                            !dmeta.param_oids.is_empty()
                                && (decl_oid == 0 || dmeta.param_oids[0] == decl_oid)
                        }
                        _ => false,
                    };
                    if oids_ok {
                        self.client_buf.advance(12);
                        let same_unnamed = self.unnamed_stmt.as_ref().is_some_and(|st| {
                            Arc::ptr_eq(&st.analysis, &analysis)
                                && !st.synced_upstream
                                && st.resolved_param_oids.is_some()
                                && st.row_desc.is_some()
                                && st.declared_param_oids.first().copied().unwrap_or(0) == decl_oid
                        });
                        if !same_unnamed {
                            let decl_vec = if num_oids == 0 {
                                Vec::new()
                            } else {
                                vec![decl_oid]
                            };
                            self.unnamed_stmt = Some(Arc::new(TrackedStatement {
                                name: String::new(),
                                sql_arc: el.original_sql.clone(),
                                label_sql: el.original_sql.clone(),
                                origin: None,
                                analysis,
                                declared_param_oids: decl_vec,
                                resolved_param_oids: Some(dmeta.param_oids.clone()),
                                row_desc: Some(dmeta.row_desc.clone()),
                                synced_upstream: false,
                            }));
                        }
                        self.write_buf.clear();
                        self.write_buf.reserve(128);
                        encode_parse_complete(&mut self.write_buf);
                        encode_parameter_description(&dmeta.param_oids, &mut self.write_buf);
                        encode_row_description(&dmeta.row_desc, &mut self.write_buf);
                        encode_ready_for_query(self.tx_status, &mut self.write_buf);
                        self.client.write_all(&self.write_buf).await?;
                        if self.client.is_tls() {
                            self.client.flush().await?;
                        }
                        self.last_turn_completed_at = Some(Instant::now());
                        return Ok(true);
                    }
                }
            }
        }

        // 2b. Peek remaining `[Bind("", ""), Describe('P', "")?, Execute("", 0), Sync]` in `self.client_buf`
        let buf: &[u8] = &self.client_buf;
        if buf.len() < 5 || buf[0] != b'B' {
            return Ok(false);
        }
        let b_len = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        if b_len < 12 {
            return Ok(false);
        }
        let b_total = 1 + (b_len as usize);
        if buf.len() < b_total + 15 {
            return Ok(false);
        }
        let bp = &buf[5..b_total];
        if bp.len() < 8 || bp[0] != 0 || bp[1] != 0 {
            return Ok(false); // Not unnamed portal "" and unnamed stmt ""
        }
        let mut bpos = 2usize;
        let num_pfmt = i16::from_be_bytes([bp[bpos], bp[bpos + 1]]);
        bpos += 2;
        let param_fmt = match num_pfmt {
            0 => 0i16,
            1 => {
                if bpos + 2 > bp.len() {
                    return Ok(false);
                }
                let f = i16::from_be_bytes([bp[bpos], bp[bpos + 1]]);
                bpos += 2;
                f
            }
            _ => return Ok(false),
        };
        if bpos + 6 > bp.len() {
            return Ok(false);
        }
        let num_params = i16::from_be_bytes([bp[bpos], bp[bpos + 1]]);
        bpos += 2;
        if num_params != 1 {
            return Ok(false);
        }
        let plen = i32::from_be_bytes([bp[bpos], bp[bpos + 1], bp[bpos + 2], bp[bpos + 3]]);
        bpos += 4;
        if plen < 0 || bpos + (plen as usize) + 2 > bp.len() {
            return Ok(false);
        }
        let param_start_in_client_buf = 5 + bpos;
        let param_end_in_client_buf = param_start_in_client_buf + (plen as usize);
        bpos += plen as usize;

        let Some((res_fmt_tag, rfmt_stack, rfmt_len)) = parse_fast_bind_result_formats(bp, bpos)
        else {
            return Ok(false);
        };

        let Some((has_describe_portal, total_client_buf_consumed)) =
            peek_fast_describe_exec_sync(buf, b_total)
        else {
            return Ok(false);
        };

        if let Some(t) = t0 {
            self.telemetry
                .stage_frontend_decode_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }

        // 3. Per-connection L1 statement match first (zero lock / zero hash on consecutive loop iterations),
        // falling back to global memoized AST cache on template transitions.
        let t_ast = if sample { Some(Instant::now()) } else { None };
        let analysis = match &self.unnamed_stmt {
            Some(st) if st.sql_arc.as_ref() == query_str => st.analysis.clone(),
            _ => analyze_sql_cached(query_str, self.usage()),
        };
        if let Some(t) = t_ast {
            self.telemetry
                .stage_ast_analyze_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }

        let StatementAnalysis::Eligible(analyzed) = analysis.as_ref() else {
            return Ok(false);
        };
        if analyzed.max_param_index != 1 || analyzed.slots.len() != 1 {
            return Ok(false);
        }
        let slot = &analyzed.slots[0];
        if !matches!(slot.binding, SlotBinding::Placeholder { param_index: 1 }) {
            return Ok(false);
        }

        // 4. Zero-allocation slice probe against MicroBuffer
        let t_buf = if sample { Some(Instant::now()) } else { None };
        let hit_ck_opt = {
            let param_raw = &self.client_buf[param_start_in_client_buf..param_end_in_client_buf];
            probe_fast_single_param_buffer(
                &mut self.micro_buffer,
                slot.template_hash,
                res_fmt_tag,
                decl_oid,
                param_fmt,
                param_raw,
            )
        };
        if let Some(t) = t_buf {
            self.telemetry
                .stage_buffer_lookup_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }

        let Some(hit_ck) = hit_ck_opt else {
            return Ok(false);
        };

        let bkey = BufferKey {
            template_hash: slot.template_hash,
            non_target_params_hash: 0,
            result_format_tag: res_fmt_tag,
            key: hit_ck,
        };
        if !self
            .finish_fast_extended_hit(FastHitReply {
                client_buf_advance: total_client_buf_consumed,
                include_parse_complete: true,
                has_describe_portal,
                result_formats: &rfmt_stack[..rfmt_len],
                analyzed,
                slot,
                bkey,
                backfill_stmt_rd_name: None,
                sample,
            })
            .await?
        {
            return Ok(false);
        }

        // Maintain unnamed_stmt lazily (zero alloc if same template repeats!)
        let same_unnamed = self.unnamed_stmt.as_ref().is_some_and(|st| {
            Arc::ptr_eq(&st.analysis, &analysis)
                && !st.synced_upstream
                && st.declared_param_oids.first().copied().unwrap_or(0) == decl_oid
        });
        if !same_unnamed {
            let decl_vec = if num_oids == 0 {
                Vec::new()
            } else {
                vec![decl_oid]
            };
            self.unnamed_stmt = Some(Arc::new(TrackedStatement {
                name: String::new(),
                sql_arc: analyzed.original_sql.clone(),
                label_sql: analyzed.original_sql.clone(),
                origin: None,
                analysis: analysis.clone(),
                declared_param_oids: decl_vec,
                resolved_param_oids: None,
                row_desc: None,
                synced_upstream: false,
            }));
        }
        Ok(true)
    }

    /// Zero-allocation fast path for `[Bind("", stmt_name, $1), Describe('P', "")?, Execute("", 0), Sync]`
    /// covering cached/named prepared statements (`psycopg3` `_pg3_*`, `pgx/v5` `lrupsc_*` & `DescribeExec`, `node-pg`).
    async fn try_fast_bind_extended_hit(
        &mut self,
        b_frame: &RawFrame,
        turn_counter: u64,
    ) -> Result<bool, WireError> {
        if self.config.mode != ProxyMode::Proxy || !self.speculation_permitted() {
            return Ok(false);
        }
        if self.config.isolation == IsolationPolicy::Burst && !self.config.burst_gap.is_zero() {
            if let Some(prev) = self.last_turn_completed_at {
                if prev.elapsed() > self.config.burst_gap {
                    return Ok(false);
                }
            }
        }

        let sample = (turn_counter & 15) == 0;
        let t0 = if sample { Some(Instant::now()) } else { None };

        // 1. Inspect Bind("", stmt_name, ...) zero-copy
        let bp = &b_frame.payload;
        if bp.len() < 8 || bp[0] != 0 {
            return Ok(false); // Portal must be unnamed ""
        }
        let Some(stmt_nul_rel) = bp[1..].iter().position(|&b| b == 0) else {
            return Ok(false);
        };
        let stmt_end = 1 + stmt_nul_rel;
        let Ok(stmt_name) = std::str::from_utf8(&bp[1..stmt_end]) else {
            return Ok(false);
        };
        let mut bpos = stmt_end + 1;
        if bpos + 4 > bp.len() {
            return Ok(false);
        }
        let num_pfmt = i16::from_be_bytes([bp[bpos], bp[bpos + 1]]);
        bpos += 2;
        let param_fmt = match num_pfmt {
            0 => 0i16,
            1 => {
                if bpos + 2 > bp.len() {
                    return Ok(false);
                }
                let f = i16::from_be_bytes([bp[bpos], bp[bpos + 1]]);
                bpos += 2;
                f
            }
            _ => return Ok(false),
        };
        if bpos + 6 > bp.len() {
            return Ok(false);
        }
        let num_params = i16::from_be_bytes([bp[bpos], bp[bpos + 1]]);
        bpos += 2;
        if num_params != 1 {
            return Ok(false);
        }
        let plen = i32::from_be_bytes([bp[bpos], bp[bpos + 1], bp[bpos + 2], bp[bpos + 3]]);
        bpos += 4;
        if plen < 0 || bpos + (plen as usize) + 2 > bp.len() {
            return Ok(false);
        }
        let param_raw = &bp[bpos..bpos + (plen as usize)];
        bpos += plen as usize;

        let Some((res_fmt_tag, rfmt_stack, rfmt_len)) = parse_fast_bind_result_formats(bp, bpos)
        else {
            return Ok(false);
        };

        // 2. Peek `[Describe('P', "")?, Execute("", 0), Sync]` in `self.client_buf`
        let Some((has_describe_portal, total_client_buf_consumed)) =
            peek_fast_describe_exec_sync(&self.client_buf, 0)
        else {
            return Ok(false);
        };

        if let Some(t) = t0 {
            self.telemetry
                .stage_frontend_decode_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }

        // 3. O(1) lookup of already-analyzed `TrackedStatement` (zero AST work!)
        let Some(tracked_stmt) = self.get_stmt(stmt_name).cloned() else {
            return Ok(false);
        };
        let StatementAnalysis::Eligible(analyzed) = tracked_stmt.analysis.as_ref() else {
            return Ok(false);
        };
        if analyzed.max_param_index != 1 || analyzed.slots.len() != 1 {
            return Ok(false);
        }
        let slot = &analyzed.slots[0];
        if !matches!(slot.binding, SlotBinding::Placeholder { param_index: 1 }) {
            return Ok(false);
        }

        let eff_oid = tracked_stmt
            .resolved_param_oids
            .as_ref()
            .and_then(|v| v.first().copied())
            .or_else(|| tracked_stmt.declared_param_oids.first().copied())
            .unwrap_or(0);

        // 4. Zero-allocation slice probe against MicroBuffer
        let t_buf = if sample { Some(Instant::now()) } else { None };
        let hit_ck_opt = probe_fast_single_param_buffer(
            &mut self.micro_buffer,
            slot.template_hash,
            res_fmt_tag,
            eff_oid,
            param_fmt,
            param_raw,
        );
        if let Some(t) = t_buf {
            self.telemetry
                .stage_buffer_lookup_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }

        let Some(hit_ck) = hit_ck_opt else {
            return Ok(false);
        };

        let stmt_to_backfill_rd = if tracked_stmt.row_desc.is_none() {
            Some(stmt_name.to_owned())
        } else {
            None
        };

        let bkey = BufferKey {
            template_hash: slot.template_hash,
            non_target_params_hash: 0,
            result_format_tag: res_fmt_tag,
            key: hit_ck,
        };
        self.finish_fast_extended_hit(FastHitReply {
            client_buf_advance: total_client_buf_consumed,
            include_parse_complete: false,
            has_describe_portal,
            result_formats: &rfmt_stack[..rfmt_len],
            analyzed,
            slot,
            bkey,
            backfill_stmt_rd_name: stmt_to_backfill_rd.as_deref(),
            sample,
        })
        .await
    }

    #[inline]
    async fn finish_fast_extended_hit(&mut self, ctx: FastHitReply<'_>) -> Result<bool, WireError> {
        let (is_from_batch, is_empty_rows, backfill_rd) = {
            let Some(hit) = self.micro_buffer.get_ref(&ctx.bkey) else {
                // Entry expired on the exact nanosecond TTL boundary; return false before advancing client_buf!
                return Ok(false);
            };
            let is_from_batch = hit.batch_parent_chain_key.is_some();
            let is_empty_rows = hit.rows.is_empty();
            let row_count = hit.rows.len();

            let t_wr_enc = if ctx.sample { Some(Instant::now()) } else { None };
            self.write_buf.clear();
            self.write_buf.reserve(96 + row_count * 64);
            if ctx.include_parse_complete {
                encode_parse_complete(&mut self.write_buf);
            }
            encode_bind_complete(&mut self.write_buf);
            if ctx.has_describe_portal {
                encode_row_description_with_formats(
                    &hit.row_desc,
                    ctx.result_formats,
                    &mut self.write_buf,
                );
            }
            for row in hit.rows.iter() {
                encode_data_row(row, &mut self.write_buf);
            }
            encode_command_complete_select(row_count, &mut self.write_buf);
            encode_ready_for_query(self.tx_status, &mut self.write_buf);
            if let Some(t) = t_wr_enc {
                self.telemetry
                    .stage_frontend_write_ns
                    .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
            }

            let rd_opt = ctx.backfill_stmt_rd_name.map(|_| hit.row_desc.clone());
            (is_from_batch, is_empty_rows, rd_opt)
        };

        self.client_buf.advance(ctx.client_buf_advance);

        if let (Some(sname), Some(rd)) = (ctx.backfill_stmt_rd_name, backfill_rd) {
            self.update_stmt_row_desc(sname, rd);
        }

        if is_from_batch {
            self.detector
                .notify_batch_hit(ctx.slot.template_hash, ctx.slot.slot_id);
        } else {
            let _ = self.detector.observe_buffer_hit(
                ctx.slot.template_hash,
                ctx.slot.slot_id,
                &ctx.analyzed.primary_table,
                &ctx.slot.column_name,
                0,
                &ctx.bkey.key,
                false,
            );
        }

        self.telemetry
            .frontend_queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .micro_buffer_hits_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .batch_served_queries_total
            .fetch_add(1, Ordering::Relaxed);
        if is_empty_rows {
            self.telemetry
                .negative_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
        }

        let t_wr_io = if ctx.sample { Some(Instant::now()) } else { None };
        self.client.write_all(&self.write_buf).await?;
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        if let Some(t) = t_wr_io {
            self.telemetry
                .stage_frontend_write_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }
        self.last_turn_completed_at = Some(Instant::now());
        Ok(true)
    }

    /// Applies the global fail-open kill-switch at a turn boundary. Entering passthrough flushes
    /// the micro-buffer and lineage ring immediately; leaving it resumes collapsing cold.
    #[inline]
    fn sync_passthrough_mode(&mut self, global_passthrough: bool) {
        if global_passthrough == self.passthrough_active {
            return;
        }
        self.passthrough_active = global_passthrough;
        if global_passthrough {
            let _ = self.micro_buffer.clear();
            let _ = self.detector.clear_all_lineage();
            self.sync_ttl_and_demotion_telemetry();
        }
    }

    async fn reject_turn_for_drain(&mut self) {
        self.telemetry.control.record_drain_rejection();
        self.write_buf.clear();
        encode_error_response(
            "FATAL",
            "57P01",
            "terminating connection due to administrator command (Rowtrap graceful drain)",
            &mut self.write_buf,
        );
        let _ = self.client.write_all(&self.write_buf).await;
        let _ = self.client.flush().await;
        self.write_buf.clear();
        encode_raw_frame(b'X', &[], &mut self.write_buf);
        let _ = self.upstream.write_all(&self.write_buf).await;
        let _ = self.upstream.flush().await;
    }

    /// Returns the template's cached RowDescription when a batch rewrite may be attempted, or
    /// `None` when the circuit breaker has quarantined the template to fail-closed passthrough.
    fn batch_meta_unless_quarantined(&mut self, template_hash: u64) -> Option<TemplateMeta> {
        if self.telemetry.control.is_quarantined(template_hash) {
            self.telemetry
                .quarantine_skips_total
                .fetch_add(1, Ordering::Relaxed);
            self.detector.blacklist_template(template_hash);
            return None;
        }
        self.template_meta.get(&template_hash).cloned()
    }

    /// Marks a `LIMIT`-specialized statement as most recently used, evicting the LRU tail beyond
    /// `MAX_LIMIT_SPECIALIZED_STMTS` (evicted backend statements are closed on the next batch).
    fn touch_limit_specialized(&mut self, name: &Arc<str>) {
        if let Some(pos) = self.limit_stmt_lru.iter().position(|n| n == name) {
            if let Some(existing) = self.limit_stmt_lru.remove(pos) {
                self.limit_stmt_lru.push_back(existing);
            }
            return;
        }
        self.limit_stmt_lru.push_back(name.clone());
        while self.limit_stmt_lru.len() > MAX_LIMIT_SPECIALIZED_STMTS {
            if let Some(evicted) = self.limit_stmt_lru.pop_front() {
                self.prepared_batch_stmts.remove(&evicted);
                self.compat_sql_cache.remove(&evicted);
                if !self.config.pgbouncer_compat {
                    self.pending_stmt_closes.push(evicted);
                }
            }
        }
    }

    #[inline]
    fn sync_ttl_and_demotion_telemetry(&mut self) {
        if self.micro_buffer.take_ttl_expired_count() > 0 {
            self.detector
                .close_expired_windows(self.config.micro_buffer_ttl);
        }
        let demotions = self.detector.take_demotions();
        if demotions > 0 {
            self.telemetry
                .ssthresh_demotions_total
                .fetch_add(demotions, Ordering::Relaxed);
        }
    }

    #[inline]
    fn check_burst_gap_expiry(&mut self) {
        if self.config.isolation == IsolationPolicy::Burst && !self.config.burst_gap.is_zero() {
            if let Some(prev) = self.last_turn_completed_at {
                if prev.elapsed() > self.config.burst_gap {
                    self.detector.close_all_open_windows();
                    let evicted = self.micro_buffer.clear();
                    if evicted > 0 {
                        self.telemetry
                            .burst_gap_flushes_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    self.sync_ttl_and_demotion_telemetry();
                }
            }
        }
    }

    /// Watch mode: earlier results are stale after a write, except that a loop which writes on every
    /// pass goes on with the keys it has not looked up yet.
    fn note_write(&mut self) {
        self.written = self.micro_buffer.keep_awaited() > 0;
        if !self.written {
            self.detector.close_all_open_windows();
        }
    }

    /// A new list of rows that is read after a write has nothing to do with keys from before it.
    fn close_loops_before_write(&mut self, linked: bool, rows: usize) {
        if self.written && !linked && rows > 1 {
            self.written = false;
            self.micro_buffer.clear();
            self.detector.close_all_open_windows();
        }
    }

    /// `ci-gate` only counts queries. `audit` also says what the proxy would save, so it has to
    /// leave out what the proxy may not touch.
    fn usage(&self) -> Usage {
        if self.config.mode == ProxyMode::Audit && self.config.safety.is_some() {
            Usage::Watch
        } else {
            Usage::Rewrite
        }
    }

    #[inline]
    fn speculation_permitted(&self) -> bool {
        if self.passthrough_active {
            return false;
        }
        match self.config.isolation {
            IsolationPolicy::Burst => self.tx_status != b'E',
            IsolationPolicy::TxOnly => self.tx_status == b'T',
        }
    }

    /// Unified MVCC / Multi-Tenant RLS / Plan-Hygiene barrier handler:
    /// - Flushes `micro_buffer` on any write/state-transition barrier.
    /// - Flushes the entire `LineageRing` whenever `mutates_session_state` (`SELECT set_config(...)`, `SET`, `RESET`)
    ///   or `DISCARD`/`DEALLOCATE ALL` executes, guaranteeing zero cross-tenant key leakage.
    /// - Maintains `prepared_batch_stmts` and client `TrackedStatement.synced_upstream` across `DISCARD` and `DEALLOCATE`.
    fn audit_can_track_rows(&self, sql: &str, mutates_session_state: bool) -> bool {
        fail_closed_rows_are_trackable(self.config.mode, sql, mutates_session_state)
            && self.speculation_permitted()
    }

    fn apply_fail_closed_barriers(
        &mut self,
        invalidate_buffer: bool,
        mutates_session_state: bool,
        plan_hygiene: &PlanHygieneAction,
    ) {
        let flush_lineage =
            mutates_session_state || matches!(plan_hygiene, PlanHygieneAction::ResetAllPlans);
        if invalidate_buffer || flush_lineage || !matches!(plan_hygiene, PlanHygieneAction::None) {
            self.telemetry
                .barrier_events_total
                .fetch_add(1, Ordering::Relaxed);
            let evicted_buf = self.micro_buffer.clear();
            let cleared_sources = if flush_lineage {
                self.detector.clear_all_lineage()
            } else {
                self.detector.close_all_open_windows();
                0
            };
            self.sync_ttl_and_demotion_telemetry();
            if evicted_buf > 0 || (mutates_session_state && cleared_sources > 0) {
                self.telemetry
                    .mvcc_write_flushes
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        match plan_hygiene {
            PlanHygieneAction::None => {}
            PlanHygieneAction::ResetAllPlans => {
                self.prepared_batch_stmts.clear();
                self.limit_stmt_lru.clear();
                self.pending_stmt_closes.clear();
                self.compat_sql_cache.clear();
                self.describe_cache.clear();
                self.template_meta.clear();
                self.mark_all_client_stmts_unsynced();
            }
            PlanHygieneAction::DeallocateOne(target) => {
                self.prepared_batch_stmts.remove(target.as_str());
                self.limit_stmt_lru.retain(|n| n.as_ref() != target.as_str());
                self.remove_stmt(target);
            }
        }
    }

    fn mark_all_client_stmts_unsynced(&mut self) {
        if let Some(st) = &mut self.unnamed_stmt {
            if st.synced_upstream || st.row_desc.is_some() {
                let mut inner = (**st).clone();
                inner.synced_upstream = false;
                inner.row_desc = None;
                *st = Arc::new(inner);
            }
        }
        for st in self.statements.values_mut() {
            if st.synced_upstream || st.row_desc.is_some() {
                let mut inner = (**st).clone();
                inner.synced_upstream = false;
                inner.row_desc = None;
                *st = Arc::new(inner);
            }
        }
    }

    fn invalidate_cached_schema_for_sql(&mut self, sql_hash: u64, template_hash: u64) {
        self.template_meta.remove(&template_hash);
        self.describe_cache.remove(&sql_hash);
        if let Some(st) = &mut self.unnamed_stmt {
            if matches!(st.analysis.as_ref(), StatementAnalysis::Eligible(el) if el.sql_hash == sql_hash)
                && st.row_desc.is_some()
            {
                let mut inner = (**st).clone();
                inner.row_desc = None;
                *st = Arc::new(inner);
            }
        }
        for st in self.statements.values_mut() {
            if matches!(st.analysis.as_ref(), StatementAnalysis::Eligible(el) if el.sql_hash == sql_hash)
                && st.row_desc.is_some()
            {
                let mut inner = (**st).clone();
                inner.row_desc = None;
                *st = Arc::new(inner);
            }
        }
    }

    /// Zero-allocation fast path for Simple Query (`'Q'`) micro-buffer hits matching a normalized
    /// single-integer equality template (`SELECT ... WHERE col = <int>`).
    async fn try_fast_simple_query_hit(
        &mut self,
        q_frame: &RawFrame,
        turn_counter: u64,
    ) -> Result<bool, WireError> {
        if self.config.mode != ProxyMode::Proxy || !self.speculation_permitted() {
            return Ok(false);
        }
        if self.config.isolation == IsolationPolicy::Burst && !self.config.burst_gap.is_zero() {
            if let Some(prev) = self.last_turn_completed_at {
                if prev.elapsed() > self.config.burst_gap {
                    return Ok(false);
                }
            }
        }
        if !self.client_buf.is_empty() {
            return Ok(false);
        }

        let sample = (turn_counter & 15) == 0;
        let t0 = if sample { Some(Instant::now()) } else { None };

        let qp = &q_frame.payload;
        if qp.len() < 15 || qp[qp.len() - 1] != 0 {
            return Ok(false);
        }
        let raw_sql_bytes = &qp[..qp.len() - 1];
        if raw_sql_bytes.contains(&0) {
            return Ok(false);
        }
        let Ok(sql) = std::str::from_utf8(raw_sql_bytes) else {
            return Ok(false);
        };
        if let Some(t) = t0 {
            self.telemetry
                .stage_frontend_decode_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }

        let t_ast = if sample { Some(Instant::now()) } else { None };
        let Some((analysis, int_val)) = try_lookup_simple_eq_int_cached(sql, self.usage()) else {
            return Ok(false);
        };
        if let Some(t) = t_ast {
            self.telemetry
                .stage_ast_analyze_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }

        let StatementAnalysis::Eligible(analyzed) = analysis.as_ref() else {
            return Ok(false);
        };
        if analyzed.max_param_index != 1 || analyzed.slots.len() != 1 {
            return Ok(false);
        }
        let slot = &analyzed.slots[0];
        if !matches!(slot.binding, SlotBinding::Placeholder { param_index: 1 }) {
            return Ok(false);
        }

        let bkey = BufferKey {
            template_hash: slot.template_hash,
            non_target_params_hash: 0,
            result_format_tag: RESULT_FMT_ALL_TEXT,
            key: CompactKey::Int(int_val),
        };

        let t_buf = if sample { Some(Instant::now()) } else { None };
        let (is_from_batch, is_empty_rows) = {
            let Some(hit) = self.micro_buffer.get_ref(&bkey) else {
                if let Some(t) = t_buf {
                    self.telemetry
                        .stage_buffer_lookup_ns
                        .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
                }
                return Ok(false);
            };
            if let Some(t) = t_buf {
                self.telemetry
                    .stage_buffer_lookup_ns
                    .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
            }
            let is_from_batch = hit.batch_parent_chain_key.is_some();
            let is_empty_rows = hit.rows.is_empty();
            let row_count = hit.rows.len();

            let t_wr_enc = if sample { Some(Instant::now()) } else { None };
            self.write_buf.clear();
            self.write_buf.reserve(96 + row_count * 64);
            encode_row_description(&hit.row_desc, &mut self.write_buf);
            for row in hit.rows.iter() {
                encode_data_row(row, &mut self.write_buf);
            }
            encode_command_complete_select(row_count, &mut self.write_buf);
            encode_ready_for_query(self.tx_status, &mut self.write_buf);
            if let Some(t) = t_wr_enc {
                self.telemetry
                    .stage_frontend_write_ns
                    .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
            }
            (is_from_batch, is_empty_rows)
        };

        if is_from_batch {
            self.detector
                .notify_batch_hit(slot.template_hash, slot.slot_id);
        } else {
            let _ = self.detector.observe_buffer_hit(
                slot.template_hash,
                slot.slot_id,
                &analyzed.primary_table,
                &slot.column_name,
                0,
                &bkey.key,
                false,
            );
        }

        self.telemetry
            .frontend_queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .micro_buffer_hits_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .batch_served_queries_total
            .fetch_add(1, Ordering::Relaxed);
        if is_empty_rows {
            self.telemetry
                .negative_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
        }

        let t_wr_io = if sample { Some(Instant::now()) } else { None };
        self.client.write_all(&self.write_buf).await?;
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        if let Some(t) = t_wr_io {
            self.telemetry
                .stage_frontend_write_ns
                .fetch_add((t.elapsed().as_nanos() as u64) * 16, Ordering::Relaxed);
        }
        self.last_turn_completed_at = Some(Instant::now());
        Ok(true)
    }

    /// Parents of a lookup on other connections. Also says whether they rule out the parent that
    /// this connection would guess: `authors.id` elsewhere names `author_id`, a local `tags.id`
    /// merely holds the same number.
    fn pool_candidates(
        &mut self,
        analyzed: &AnalyzedSelect,
        cand: &ExtractedSlotCandidate<'_>,
    ) -> (Vec<PoolCandidate>, bool) {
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

    /// Returns true if the pool keeps counting the lookup before this batch.
    fn observe_pooled(
        &mut self,
        analyzed: &AnalyzedSelect,
        cand: &ExtractedSlotCandidate<'_>,
        candidates: &[PoolCandidate],
        own: OwnMatch,
    ) -> bool {
        let observed = match &self.pool {
            Some(pool) => pool.observe(&pool_lookup(analyzed, cand), candidates, own, &self.telemetry),
            None => Observed::default(),
        };
        if self.config.mode == ProxyMode::Audit && (own != OwnMatch::None || !observed.pending.is_empty()) {
            self.running.lookups.push(cand.slot.template_hash);
        }
        self.running.pooled.extend(observed.pending);
        observed.keeps_seed
    }

    /// The query that was sent last has finished after `db_ns`. Runs before the client gets the end
    /// of the answer, so that a report made as soon as the client is done is complete.
    fn finish_query(&mut self, db_ns: u64) {
        if self.config.mode != ProxyMode::Audit {
            return;
        }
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

    /// Audit mode: the SQL without comments and the call site they name, if it has any comments.
    fn split_comments(&self, sql: &str) -> Option<(String, Option<Arc<Origin>>)> {
        (self.config.mode == ProxyMode::Audit).then(|| split_comments(sql))?
    }

    /// Moves findings to the parent that turned out to explain them better.
    fn sync_reattributions(&mut self) {
        for moved in self.detector.take_reattributions() {
            self.telemetry.reattribute(&moved);
        }
    }

    async fn sleep_sim_rtt(&self) {
        if !self.config.sim_rtt.is_zero() {
            precise_async_sleep(self.config.sim_rtt).await;
        }
    }

    async fn handle_simple_query_turn(
        &mut self,
        raw_frame: &RawFrame,
        sql: &str,
    ) -> Result<(), WireError> {
        self.telemetry
            .frontend_queries_total
            .fetch_add(1, Ordering::Relaxed);

        let t_ast = Instant::now();
        let split = self.split_comments(sql);
        let sql = match &split {
            Some((clean, origin)) => {
                self.running.origin.clone_from(origin);
                clean.as_str()
            }
            None => sql,
        };
        let (analysis, norm_int_opt) = match try_lookup_simple_eq_int_cached(sql, self.usage()) {
            Some((a, v)) => (a, Some(v)),
            None => (analyze_sql_cached(sql, self.usage()), None),
        };
        self.telemetry
            .stage_ast_analyze_ns
            .fetch_add(t_ast.elapsed().as_nanos() as u64, Ordering::Relaxed);

        match analysis.as_ref() {
            StatementAnalysis::FailClosed {
                invalidate_buffer,
                mutates_session_state,
                plan_hygiene,
                ..
            } => {
                self.telemetry
                    .fail_closed_total
                    .fetch_add(1, Ordering::Relaxed);
                self.apply_fail_closed_barriers(
                    *invalidate_buffer,
                    *mutates_session_state,
                    plan_hygiene,
                );
                if is_write_in_loop(&analysis) {
                    self.note_write();
                }
                let sql_arc: Arc<str> = Arc::from(sql);
                let capture = self.audit_can_track_rows(sql, *mutates_session_state);
                self.execute_passthrough_simple(raw_frame, &sql_arc, "", capture, None)
                    .await
            }
            StatementAnalysis::PureReadNoSlot { primary_table, .. } => {
                let capture = self.speculation_permitted();
                let sql_arc: Arc<str> = Arc::from(sql);
                self.execute_passthrough_simple(raw_frame, &sql_arc, primary_table, capture, None)
                    .await
            }
            StatementAnalysis::Eligible(analyzed) => {
                if !self.speculation_permitted() {
                    return self
                        .execute_passthrough_simple(
                            raw_frame,
                            &analyzed.original_sql,
                            &analyzed.primary_table,
                            false,
                            None,
                        )
                        .await;
                }

                let candidates = match norm_int_opt {
                    Some(v)
                        if analyzed.max_param_index == 1
                            && analyzed.slots.len() == 1
                            && matches!(
                                analyzed.slots[0].binding,
                                SlotBinding::Placeholder { param_index: 1 }
                            ) =>
                    {
                        vec![ExtractedSlotCandidate {
                            slot: &analyzed.slots[0],
                            candidate_keys: [Some(CompactKey::Int(v)), None, None],
                            candidate_len: 1,
                            other_params: Vec::new(),
                            other_param_oids: Vec::new(),
                            non_target_params_hash: 0,
                        }]
                    }
                    _ => extract_simple_slot_candidates(analyzed),
                };
                if candidates.is_empty() {
                    return self
                        .execute_passthrough_simple(
                            raw_frame,
                            &analyzed.original_sql,
                            &analyzed.primary_table,
                            true,
                            None,
                        )
                        .await;
                }

                // 1. Zero-allocation Micro-Buffer lookup
                let t_buf = Instant::now();
                for cand in &candidates {
                    for ki in 0..cand.candidate_len {
                        let Some(key) = &cand.candidate_keys[ki] else {
                            continue;
                        };
                        let bkey = BufferKey {
                            template_hash: cand.slot.template_hash,
                            non_target_params_hash: 0,
                            result_format_tag: RESULT_FMT_ALL_TEXT,
                            key: key.clone(),
                        };
                        if let Some(hit) = self.micro_buffer.get(&bkey) {
                            self.telemetry
                                .stage_buffer_lookup_ns
                                .fetch_add(t_buf.elapsed().as_nanos() as u64, Ordering::Relaxed);

                            if self.config.mode == ProxyMode::Proxy {
                                if hit.batch_parent_chain_key.is_some() {
                                    self.detector
                                        .notify_batch_hit(cand.slot.template_hash, cand.slot.slot_id);
                                } else {
                                    let _ = self.detector.observe_buffer_hit(
                                        cand.slot.template_hash,
                                        cand.slot.slot_id,
                                        &analyzed.primary_table,
                                        &cand.slot.column_name,
                                        0,
                                        key,
                                        false,
                                    );
                                }
                                self.telemetry
                                    .micro_buffer_hits_total
                                    .fetch_add(1, Ordering::Relaxed);
                                self.telemetry
                                    .batch_served_queries_total
                                    .fetch_add(1, Ordering::Relaxed);
                                if hit.rows.is_empty() {
                                    self.telemetry
                                        .negative_cache_hits_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                let t_wr = Instant::now();
                                self.write_buf.clear();
                                encode_row_description(&hit.row_desc, &mut self.write_buf);
                                for row in hit.rows.iter() {
                                    encode_data_row(row, &mut self.write_buf);
                                }
                                encode_command_complete_select(hit.rows.len(), &mut self.write_buf);
                                encode_ready_for_query(self.tx_status, &mut self.write_buf);
                                self.client.write_all(&self.write_buf).await?;
                                if self.client.is_tls() {
                                    self.client.flush().await?;
                                }
                                self.telemetry.stage_frontend_write_ns.fetch_add(
                                    t_wr.elapsed().as_nanos() as u64,
                                    Ordering::Relaxed,
                                );
                                return Ok(());
                            } else {
                                // A prefetched key belongs to the chain whose batch fetched it.
                                let (pooled, _) = self.pool_candidates(analyzed, cand);
                                let batch_chain = hit.batch_parent_chain_key;
                                let matched_parent = self.detector.observe_buffer_hit(
                                    cand.slot.template_hash,
                                    cand.slot.slot_id,
                                    &analyzed.primary_table,
                                    &cand.slot.column_name,
                                    0,
                                    key,
                                    true,
                                );
                                self.sync_reattributions();
                                let own = match (batch_chain, &matched_parent) {
                                    // A repeated key is counted below, if at all.
                                    (Some(_), _) | (None, Some(_)) => OwnMatch::Hit,
                                    (None, None) => OwnMatch::None,
                                };
                                self.observe_pooled(analyzed, cand, &pooled, own);
                                if let Some(chain_key) = batch_chain {
                                    let chain_key = self
                                        .detector
                                        .audit_prefetch_hit(
                                            cand.slot.template_hash,
                                            cand.slot.slot_id,
                                            0,
                                        )
                                        .unwrap_or(chain_key);
                                    self.running.chain = self
                                        .telemetry
                                        .record_prefetch_hit(chain_key, cand.slot.template_hash);
                                } else if let Some(mp) = &matched_parent {
                                    self.running.chain = self
                                        .telemetry
                                        .record_repeat_hit(mp, cand.slot.template_hash);
                                }
                                let audit_link = matched_parent.map(|mp| {
                                    SingleCacheCtx {
                                        template_hash: cand.slot.template_hash,
                                        parent_source_id: mp.parent_source_id,
                                        key: key.clone(),
                                        non_target_hash: 0,
                                    }
                                });
                                return self
                                    .execute_passthrough_simple(
                                        raw_frame,
                                        &analyzed.original_sql,
                                        &analyzed.primary_table,
                                        true,
                                        audit_link,
                                    )
                                    .await;
                            }
                        }
                    }
                }
                self.telemetry
                    .stage_buffer_lookup_ns
                    .fetch_add(t_buf.elapsed().as_nanos() as u64, Ordering::Relaxed);

                // 2. Cache miss -> evaluate N+1 waterfall detector
                let t_lin = Instant::now();
                let is_audit = self.config.mode == ProxyMode::Audit;
                let mut chosen_match: Option<(
                    usize,
                    Option<crate::lineage::BatchPlan>,
                    (u64, CompactKey),
                )> = None;
                for (cand_idx, cand) in candidates.iter().enumerate() {
                    let has_meta = self.template_meta.contains_key(&cand.slot.template_hash);
                    let cand_slice = cand.keys_slice();
                    let (pooled, overruled) = self.pool_candidates(analyzed, cand);
                    if overruled {
                        self.observe_pooled(analyzed, cand, &pooled, OwnMatch::None);
                        continue;
                    }
                    let (mut plan, matched, credit_hit) = self.detector.evaluate_miss_for_slot(
                        &MissedSlotQuery {
                            template_hash: cand.slot.template_hash,
                            slot_id: cand.slot.slot_id,
                            child_table: &analyzed.primary_table,
                            slot_col_name: &cand.slot.column_name,
                            non_target_params_hash: 0,
                            result_format_tag: RESULT_FMT_ALL_TEXT,
                            candidate_keys: &cand_slice,
                            has_template_meta: has_meta,
                            is_audit_mode: is_audit,
                        },
                        &mut self.micro_buffer,
                    );
                    self.sync_reattributions();
                    let own = match (&plan, &matched, &credit_hit) {
                        (Some(_), ..) => OwnMatch::Batch,
                        (None, _, Some(_)) => OwnMatch::Hit,
                        (None, Some(_), None) => OwnMatch::Seed,
                        (None, None, None) => OwnMatch::None,
                    };
                    let pool_keeps_seed = self.observe_pooled(analyzed, cand, &pooled, own);
                    if let Some(mp) = credit_hit {
                        self.running.chain = self.telemetry.record_prefetch_hit(
                            chain_parent_key(&mp.parent_sql, &mp.parent_col_name),
                            cand.slot.template_hash,
                        );
                    }
                    if let Some(m) = matched {
                        if let Some(plan) = plan.as_mut().filter(|_| pool_keeps_seed) {
                            plan.first_lookup_ns = None;
                        }
                        chosen_match = Some((cand_idx, plan, m));
                        break;
                    }
                }
                self.telemetry
                    .stage_lineage_ingest_ns
                    .fetch_add(t_lin.elapsed().as_nanos() as u64, Ordering::Relaxed);

                if let Some((cand_idx, Some(plan), (parent_source_id, matched_key))) = &chosen_match
                {
                    let cand = &candidates[*cand_idx];
                    let chain_parent_key = self.telemetry.record_chain_batch(&ChainBatchEvent {
                        parent_sql: &plan.parent_sql,
                        parent_table: &plan.parent_table,
                        parent_column: &plan.parent_col_name,
                        child_hash: cand.slot.template_hash,
                        child_template_sql: &cand.slot.template_sql,
                        child_sql: &analyzed.original_sql,
                        child_table: &analyzed.primary_table,
                        child_column: &cand.slot.column_name,
                        batch_keys_len: plan.batch_keys.len() as u64,
                        first_lookup_ns: plan.first_lookup_ns,
                    });
                    if let Some(ns) = plan.first_lookup_ns {
                        self.detector.count_first_lookup(
                            cand.slot.template_hash,
                            cand.slot.slot_id,
                            cand.non_target_params_hash,
                            ns,
                        );
                    }
                    self.running.chain = Some(ChainId::new(
                        &plan.parent_sql,
                        &plan.parent_col_name,
                        cand.slot.template_hash,
                    ));

                    if self.config.mode == ProxyMode::Audit {
                        if let Some(meta) = self.template_meta.get(&cand.slot.template_hash) {
                            for k in plan.batch_keys.iter().skip(1) {
                                self.micro_buffer.insert_tagged(
                                    BufferKey {
                                        template_hash: cand.slot.template_hash,
                                        non_target_params_hash: 0,
                                        result_format_tag: RESULT_FMT_ALL_TEXT,
                                        key: k.clone(),
                                    },
                                    meta.row_desc.clone(),
                                    Vec::new(),
                                    Some(chain_parent_key),
                                );
                            }
                        }
                        return self
                            .execute_passthrough_simple(
                                raw_frame,
                                &analyzed.original_sql,
                                &analyzed.primary_table,
                                true,
                                Some(SingleCacheCtx {
                                    template_hash: cand.slot.template_hash,
                                    parent_source_id: *parent_source_id,
                                    key: matched_key.clone(),
                                    non_target_hash: 0,
                                }),
                            )
                            .await;
                    }

                    if let Some(meta) = self.batch_meta_unless_quarantined(cand.slot.template_hash) {
                        match self
                            .execute_internal_lateral_batch(BatchDispatchRequest {
                                analyzed,
                                slot: cand.slot,
                                family: plan.family,
                                batch_keys: &plan.batch_keys,
                                other_params: &[],
                                other_param_oids: &[],
                                client_result_formats: &[0],
                                expected_orig_row_desc: &meta.row_desc,
                                parent_source_id: plan.parent_source_id,
                                chain_parent_key,
                            })
                            .await?
                        {
                            BatchExecOutcome::Success(first_key_rows) => {
                                self.telemetry
                                    .batch_served_queries_total
                                    .fetch_add(1, Ordering::Relaxed);
                                if first_key_rows.is_empty() {
                                    self.telemetry
                                        .negative_cache_hits_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                let t_wr = Instant::now();
                                self.write_buf.clear();
                                encode_row_description_with_formats(
                                    &meta.row_desc,
                                    &[0],
                                    &mut self.write_buf,
                                );
                                for row in &first_key_rows {
                                    encode_data_row(row, &mut self.write_buf);
                                }
                                encode_command_complete_select(
                                    first_key_rows.len(),
                                    &mut self.write_buf,
                                );
                                encode_ready_for_query(self.tx_status, &mut self.write_buf);
                                self.client.write_all(&self.write_buf).await?;
                                if self.client.is_tls() {
                                    self.client.flush().await?;
                                }
                                self.telemetry.stage_frontend_write_ns.fetch_add(
                                    t_wr.elapsed().as_nanos() as u64,
                                    Ordering::Relaxed,
                                );
                                return Ok(());
                            }
                            BatchExecOutcome::TransientRetryPassthrough => {
                                debug!(
                                    "Transient stale plan/schema invalidated for Simple Query template {}; refreshing via passthrough",
                                    cand.slot.template_hash
                                );
                            }
                            BatchExecOutcome::PermanentFallback => {
                                warn!(
                                    "Batch rewrite failed closed for Simple Query template {}; falling back",
                                    cand.slot.template_hash
                                );
                                self.detector.blacklist_template(cand.slot.template_hash);
                            }
                        }
                    }
                }

                let single_cache_ctx =
                    if let Some((cand_idx, _, (parent_src_id, mkey))) = chosen_match {
                        Some(SingleCacheCtx {
                            template_hash: candidates[cand_idx].slot.template_hash,
                            parent_source_id: parent_src_id,
                            key: mkey,
                            non_target_hash: 0,
                        })
                    } else if candidates.len() == 1 && candidates[0].candidate_len == 1 {
                        candidates[0].candidate_keys[0].clone().map(|k| SingleCacheCtx {
                            template_hash: candidates[0].slot.template_hash,
                            parent_source_id: 0,
                            key: k,
                            non_target_hash: 0,
                        })
                    } else {
                        None
                    };

                self.execute_passthrough_simple(
                    raw_frame,
                    &analyzed.original_sql,
                    &analyzed.primary_table,
                    true,
                    single_cache_ctx,
                )
                .await
            }
        }
    }

    async fn execute_passthrough_simple(
        &mut self,
        raw_frame: &RawFrame,
        origin_sql: &Arc<str>,
        primary_table: &str,
        capture_lineage: bool,
        cache_single_ctx: Option<SingleCacheCtx>,
    ) -> Result<(), WireError> {
        let t_up = Instant::now();
        self.telemetry
            .backend_queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .passthrough_queries_total
            .fetch_add(1, Ordering::Relaxed);

        let mut req_buf = BytesMut::with_capacity(5 + raw_frame.payload.len());
        raw_frame.encode_into(&mut req_buf);

        self.sleep_sim_rtt().await;
        self.upstream.write_all(&req_buf).await?;
        self.upstream.flush().await?;

        self.write_buf.clear();
        let mut captured_rd: Option<RowDescription> = None;
        let mut captured_rows: Vec<Bytes> = Vec::new();
        let mut saw_error = false;
        let mut client_wait = Duration::ZERO;

        loop {
            let Some(bframe) = read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
            else {
                return Err(WireError::Protocol(
                    "upstream closed mid-SimpleQuery".to_owned(),
                ));
            };

            match bframe.tag {
                b'G' | b'H' | b'W' => {
                    self.telemetry
                        .stage_upstream_exec_ns
                        .fetch_add(t_up.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    return self.relay_timed_copy(bframe, t_up).await;
                }
                b'T' if capture_lineage || cache_single_ctx.is_some() => {
                    if let Ok(rd) = RowDescription::parse(bframe.payload.clone()) {
                        captured_rd = Some(rd);
                    }
                }
                b'D' if (capture_lineage || cache_single_ctx.is_some())
                    && captured_rows.len() <= MAX_LINEAGE_ROWS_PER_SOURCE =>
                {
                    captured_rows.push(bframe.payload.clone());
                }
                b'E' => {
                    saw_error = true;
                }
                b'Z' if !bframe.payload.is_empty() => {
                    self.tx_status = bframe.payload[0];
                    bframe.encode_into(&mut self.write_buf);
                    break;
                }
                _ => {}
            }

            bframe.encode_into(&mut self.write_buf);
            if self.write_buf.len() >= 65536 {
                let t_client = Instant::now();
                self.client.write_all(&self.write_buf).await?;
                client_wait += t_client.elapsed();
                self.write_buf.clear();
            }
        }

        let upstream_time = t_up.elapsed();
        self.telemetry
            .stage_upstream_exec_ns
            .fetch_add(upstream_time.as_nanos() as u64, Ordering::Relaxed);
        self.finish_query(upstream_time.saturating_sub(client_wait).as_nanos() as u64);

        if let (Some(pool), Some(rd), true) = (&self.pool, &captured_rd, capture_lineage && !saw_error) {
            pool.publish(origin_sql, primary_table, rd, &captured_rows);
        }

        let t_wr = Instant::now();
        if !self.write_buf.is_empty() {
            self.client.write_all(&self.write_buf).await?;
        }
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        self.telemetry
            .stage_frontend_write_ns
            .fetch_add(t_wr.elapsed().as_nanos() as u64, Ordering::Relaxed);

        if !saw_error {
            if let Some(rd) = captured_rd {
                let t_lin = Instant::now();
                let rd_arc = Arc::new(rd);
                let link = cache_single_ctx.as_ref().and_then(|ctx| {
                    if ctx.parent_source_id != 0 {
                        Some((ctx.template_hash, ctx.parent_source_id))
                    } else {
                        None
                    }
                });
                if capture_lineage && !captured_rows.is_empty() {
                    self.close_loops_before_write(link.is_some(), captured_rows.len());
                    self.detector.record_result_rows(
                        origin_sql,
                        primary_table,
                        &rd_arc,
                        &captured_rows,
                        link,
                    );
                }
                if let Some(ctx) = cache_single_ctx {
                    self.template_meta.insert(
                        ctx.template_hash,
                        TemplateMeta {
                            row_desc: rd_arc.clone(),
                        },
                    );
                    if captured_rows.len() <= MAX_LINEAGE_ROWS_PER_SOURCE {
                        self.micro_buffer.insert(
                            BufferKey {
                                template_hash: ctx.template_hash,
                                non_target_params_hash: ctx.non_target_hash,
                                result_format_tag: RESULT_FMT_ALL_TEXT,
                                key: ctx.key,
                            },
                            rd_arc,
                            captured_rows,
                        );
                    }
                }
                self.telemetry
                    .stage_lineage_ingest_ns
                    .fetch_add(t_lin.elapsed().as_nanos() as u64, Ordering::Relaxed);
            }
        }

        Ok(())
    }

    async fn handle_extended_pipeline_turn(
        &mut self,
        pipeline: Vec<(RawFrame, FrontendMsg)>,
    ) -> Result<(), WireError> {
        let ends_with_sync = matches!(pipeline.last().map(|(_, m)| m), Some(FrontendMsg::Sync));
        if !ends_with_sync {
            return self.passthrough_extended_pipeline(&pipeline).await;
        }

        // Fast-path memoized `[Parse, Describe('S'), Sync]` prepare-only turns (used heavily by Go pgx/v5 DescribeExec & libpq)
        if pipeline.len() == 3
            && self.config.mode == ProxyMode::Proxy
            && self.speculation_permitted()
        {
            if let (
                FrontendMsg::Parse {
                    stmt_name,
                    query,
                    param_oids,
                },
                FrontendMsg::Describe {
                    kind: b'S',
                    name: desc_name,
                },
                FrontendMsg::Sync,
            ) = (&pipeline[0].1, &pipeline[1].1, &pipeline[2].1)
            {
                if stmt_name == desc_name {
                    let t_ast = Instant::now();
                    let analysis = analyze_sql_cached(query, self.usage());
                    self.telemetry
                        .stage_ast_analyze_ns
                        .fetch_add(t_ast.elapsed().as_nanos() as u64, Ordering::Relaxed);

                    if let StatementAnalysis::Eligible(el) = analysis.as_ref() {
                        if let Some(dmeta) = self.describe_cache.get(&el.sql_hash).cloned() {
                            let oids_compatible = param_oids.len() <= dmeta.param_oids.len()
                                && param_oids
                                    .iter()
                                    .enumerate()
                                    .all(|(i, &oid)| oid == 0 || dmeta.param_oids[i] == oid);
                            if oids_compatible {
                                self.put_stmt(
                                    stmt_name,
                                    Arc::new(TrackedStatement {
                                        name: stmt_name.clone(),
                                        sql_arc: el.original_sql.clone(),
                                        label_sql: el.original_sql.clone(),
                                        origin: None,
                                        analysis,
                                        declared_param_oids: param_oids.clone(),
                                        resolved_param_oids: Some(dmeta.param_oids.clone()),
                                        row_desc: Some(dmeta.row_desc.clone()),
                                        synced_upstream: false,
                                    }),
                                );
                                let t_wr = Instant::now();
                                self.write_buf.clear();
                                encode_parse_complete(&mut self.write_buf);
                                encode_parameter_description(&dmeta.param_oids, &mut self.write_buf);
                                encode_row_description(&dmeta.row_desc, &mut self.write_buf);
                                encode_ready_for_query(self.tx_status, &mut self.write_buf);
                                self.client.write_all(&self.write_buf).await?;
                                if self.client.is_tls() {
                                    self.client.flush().await?;
                                }
                                self.telemetry.stage_frontend_write_ns.fetch_add(
                                    t_wr.elapsed().as_nanos() as u64,
                                    Ordering::Relaxed,
                                );
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        let mut parse_idx: Option<usize> = None;
        let mut bind_idx: Option<usize> = None;
        let mut execute_idx: Option<usize> = None;
        let mut describe_stmt_idx: Option<usize> = None;
        let mut has_unsupported_msg = false;

        for (i, (_, msg)) in pipeline.iter().enumerate() {
            match msg {
                FrontendMsg::Parse { .. } => {
                    if parse_idx.is_some() {
                        has_unsupported_msg = true;
                        break;
                    }
                    parse_idx = Some(i);
                }
                FrontendMsg::Bind { .. } => {
                    if bind_idx.is_some() {
                        has_unsupported_msg = true;
                        break;
                    }
                    bind_idx = Some(i);
                }
                FrontendMsg::Describe { kind: b'S', .. } => {
                    if describe_stmt_idx.is_some() {
                        has_unsupported_msg = true;
                        break;
                    }
                    describe_stmt_idx = Some(i);
                }
                FrontendMsg::Describe { kind: b'P', .. } => {}
                FrontendMsg::Execute { max_rows: 0, .. } => {
                    if execute_idx.is_some() {
                        has_unsupported_msg = true;
                        break;
                    }
                    execute_idx = Some(i);
                }
                FrontendMsg::Close { kind: b'S', name } => {
                    if self.get_stmt(name).is_some_and(|st| st.synced_upstream) {
                        has_unsupported_msg = true;
                        break;
                    }
                }
                FrontendMsg::Close { kind: b'P', .. } | FrontendMsg::Sync => {}
                _ => {
                    has_unsupported_msg = true;
                    break;
                }
            }
        }

        if has_unsupported_msg || bind_idx.is_none() || execute_idx.is_none() {
            return self.passthrough_extended_pipeline(&pipeline).await;
        }

        self.telemetry
            .frontend_queries_total
            .fetch_add(1, Ordering::Relaxed);

        let t_ast = Instant::now();
        if let Some(p_idx) = parse_idx {
            if let FrontendMsg::Parse {
                stmt_name,
                query,
                param_oids,
            } = &pipeline[p_idx].1
            {
                let split = self.split_comments(query);
                let clean = split.as_ref().map_or(query.as_str(), |(clean, _)| clean);
                let analysis = analyze_sql_cached(clean, self.usage());
                let (label_sql, cached_rd): (Arc<str>, _) = match analysis.as_ref() {
                    StatementAnalysis::Eligible(el) => {
                        let rd = if describe_stmt_idx.is_some() {
                            el.slots
                                .iter()
                                .find_map(|s| self.template_meta.get(&s.template_hash))
                                .map(|m| Arc::new(m.row_desc.with_result_formats(&[0])))
                        } else {
                            None
                        };
                        (el.original_sql.clone(), rd)
                    }
                    _ => (Arc::from(clean), None),
                };
                let (sql_arc, origin) = match split {
                    Some((_, origin)) => (Arc::from(query.as_str()), origin),
                    None => (label_sql.clone(), None),
                };
                self.put_stmt(
                    stmt_name,
                    Arc::new(TrackedStatement {
                        name: stmt_name.clone(),
                        sql_arc,
                        label_sql,
                        origin,
                        analysis,
                        declared_param_oids: param_oids.clone(),
                        resolved_param_oids: None,
                        row_desc: cached_rd,
                        synced_upstream: false,
                    }),
                );
            }
        }
        self.telemetry
            .stage_ast_analyze_ns
            .fetch_add(t_ast.elapsed().as_nanos() as u64, Ordering::Relaxed);

        let FrontendMsg::Bind {
            stmt_name,
            param_formats,
            params,
            result_formats,
            ..
        } = &pipeline[bind_idx.expect("checked Some")].1
        else {
            unreachable!()
        };

        let Some(tracked_stmt) = self.get_stmt(stmt_name).cloned() else {
            return self
                .passthrough_extended_single_counted(&pipeline, false, None)
                .await;
        };
        self.running.origin.clone_from(&tracked_stmt.origin);

        let can_synthesize_describe_stmt = match describe_stmt_idx {
            None => true,
            Some(d_idx) => {
                if let FrontendMsg::Describe { name: d_name, .. } = &pipeline[d_idx].1 {
                    self.get_stmt(d_name).is_some_and(|st| {
                        st.row_desc.is_some()
                            && (st.resolved_param_oids.is_some()
                                || st.declared_param_oids.iter().all(|&oid| oid != 0))
                    })
                } else {
                    false
                }
            }
        };

        match tracked_stmt.analysis.as_ref() {
            StatementAnalysis::FailClosed {
                invalidate_buffer,
                mutates_session_state,
                plan_hygiene,
                ..
            } => {
                self.telemetry
                    .fail_closed_total
                    .fetch_add(1, Ordering::Relaxed);
                self.apply_fail_closed_barriers(
                    *invalidate_buffer,
                    *mutates_session_state,
                    plan_hygiene,
                );
                if is_write_in_loop(&tracked_stmt.analysis) {
                    self.note_write();
                }
                let capture =
                    self.audit_can_track_rows(&tracked_stmt.label_sql, *mutates_session_state);
                self.passthrough_extended_single_counted(&pipeline, capture, None)
                    .await
            }
            StatementAnalysis::PureReadNoSlot { .. } => {
                let capture = self.speculation_permitted();
                self.passthrough_extended_single_counted(&pipeline, capture, None)
                    .await
            }
            StatementAnalysis::Eligible(analyzed) => {
                if !self.speculation_permitted() || !can_synthesize_describe_stmt {
                    let capture = self.speculation_permitted();
                    return self
                        .passthrough_extended_single_counted(&pipeline, capture, None)
                        .await;
                }

                let candidates = extract_extended_slot_candidates(
                    analyzed,
                    &tracked_stmt,
                    param_formats,
                    params,
                );
                if candidates.is_empty() {
                    return self
                        .passthrough_extended_single_counted(&pipeline, true, None)
                        .await;
                }

                let result_format_tag = compute_result_format_tag(result_formats);

                // 1. Zero-allocation Micro-Buffer lookup
                let t_buf = Instant::now();
                for cand in &candidates {
                    for ki in 0..cand.candidate_len {
                        let Some(key) = &cand.candidate_keys[ki] else {
                            continue;
                        };
                        let bkey = BufferKey {
                            template_hash: cand.slot.template_hash,
                            non_target_params_hash: cand.non_target_params_hash,
                            result_format_tag,
                            key: key.clone(),
                        };
                        if let Some(hit) = self.micro_buffer.get(&bkey) {
                            self.telemetry
                                .stage_buffer_lookup_ns
                                .fetch_add(t_buf.elapsed().as_nanos() as u64, Ordering::Relaxed);

                            if self.config.mode == ProxyMode::Proxy {
                                if hit.batch_parent_chain_key.is_some() {
                                    self.detector
                                        .notify_batch_hit(cand.slot.template_hash, cand.slot.slot_id);
                                } else {
                                    let _ = self.detector.observe_buffer_hit(
                                        cand.slot.template_hash,
                                        cand.slot.slot_id,
                                        &analyzed.primary_table,
                                        &cand.slot.column_name,
                                        cand.non_target_params_hash,
                                        key,
                                        false,
                                    );
                                }
                                self.telemetry
                                    .micro_buffer_hits_total
                                    .fetch_add(1, Ordering::Relaxed);
                                self.telemetry
                                    .batch_served_queries_total
                                    .fetch_add(1, Ordering::Relaxed);
                                if hit.rows.is_empty() {
                                    self.telemetry
                                        .negative_cache_hits_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                if tracked_stmt.row_desc.is_none() {
                                    self.update_stmt_row_desc(stmt_name, hit.row_desc.clone());
                                }
                                let t_wr = Instant::now();
                                self.emit_synthetic_extended_response(
                                    &pipeline,
                                    &hit.row_desc,
                                    hit.rows.as_slice(),
                                    result_formats,
                                )
                                .await?;
                                self.telemetry.stage_frontend_write_ns.fetch_add(
                                    t_wr.elapsed().as_nanos() as u64,
                                    Ordering::Relaxed,
                                );
                                return Ok(());
                            } else {
                                // A prefetched key belongs to the chain whose batch fetched it.
                                let (pooled, _) = self.pool_candidates(analyzed, cand);
                                let batch_chain = hit.batch_parent_chain_key;
                                let matched_parent = self.detector.observe_buffer_hit(
                                    cand.slot.template_hash,
                                    cand.slot.slot_id,
                                    &analyzed.primary_table,
                                    &cand.slot.column_name,
                                    cand.non_target_params_hash,
                                    key,
                                    true,
                                );
                                self.sync_reattributions();
                                let own = match (batch_chain, &matched_parent) {
                                    // A repeated key is counted below, if at all.
                                    (Some(_), _) | (None, Some(_)) => OwnMatch::Hit,
                                    (None, None) => OwnMatch::None,
                                };
                                self.observe_pooled(analyzed, cand, &pooled, own);
                                if let Some(chain_key) = batch_chain {
                                    let chain_key = self
                                        .detector
                                        .audit_prefetch_hit(
                                            cand.slot.template_hash,
                                            cand.slot.slot_id,
                                            cand.non_target_params_hash,
                                        )
                                        .unwrap_or(chain_key);
                                    self.running.chain = self
                                        .telemetry
                                        .record_prefetch_hit(chain_key, cand.slot.template_hash);
                                } else if let Some(mp) = &matched_parent {
                                    self.running.chain = self
                                        .telemetry
                                        .record_repeat_hit(mp, cand.slot.template_hash);
                                }
                                let audit_link = matched_parent.map(|mp| {
                                    SingleCacheCtx {
                                        template_hash: cand.slot.template_hash,
                                        parent_source_id: mp.parent_source_id,
                                        key: key.clone(),
                                        non_target_hash: cand.non_target_params_hash,
                                    }
                                });
                                return self
                                    .passthrough_extended_single_counted(&pipeline, true, audit_link)
                                    .await;
                            }
                        }
                    }
                }
                self.telemetry
                    .stage_buffer_lookup_ns
                    .fetch_add(t_buf.elapsed().as_nanos() as u64, Ordering::Relaxed);

                // 2. Cache miss -> evaluate N+1 waterfall detector
                let t_lin = Instant::now();
                let is_audit = self.config.mode == ProxyMode::Audit;
                let mut chosen_match: Option<(
                    usize,
                    Option<crate::lineage::BatchPlan>,
                    (u64, CompactKey),
                )> = None;
                for (cand_idx, cand) in candidates.iter().enumerate() {
                    let has_meta = self.template_meta.contains_key(&cand.slot.template_hash);
                    let cand_slice = cand.keys_slice();
                    let (pooled, overruled) = self.pool_candidates(analyzed, cand);
                    if overruled {
                        self.observe_pooled(analyzed, cand, &pooled, OwnMatch::None);
                        continue;
                    }
                    let (mut plan, matched, credit_hit) = self.detector.evaluate_miss_for_slot(
                        &MissedSlotQuery {
                            template_hash: cand.slot.template_hash,
                            slot_id: cand.slot.slot_id,
                            child_table: &analyzed.primary_table,
                            slot_col_name: &cand.slot.column_name,
                            non_target_params_hash: cand.non_target_params_hash,
                            result_format_tag,
                            candidate_keys: &cand_slice,
                            has_template_meta: has_meta,
                            is_audit_mode: is_audit,
                        },
                        &mut self.micro_buffer,
                    );
                    self.sync_reattributions();
                    let own = match (&plan, &matched, &credit_hit) {
                        (Some(_), ..) => OwnMatch::Batch,
                        (None, _, Some(_)) => OwnMatch::Hit,
                        (None, Some(_), None) => OwnMatch::Seed,
                        (None, None, None) => OwnMatch::None,
                    };
                    let pool_keeps_seed = self.observe_pooled(analyzed, cand, &pooled, own);
                    if let Some(mp) = credit_hit {
                        self.running.chain = self.telemetry.record_prefetch_hit(
                            chain_parent_key(&mp.parent_sql, &mp.parent_col_name),
                            cand.slot.template_hash,
                        );
                    }
                    if let Some(m) = matched {
                        if let Some(plan) = plan.as_mut().filter(|_| pool_keeps_seed) {
                            plan.first_lookup_ns = None;
                        }
                        chosen_match = Some((cand_idx, plan, m));
                        break;
                    }
                }
                self.telemetry
                    .stage_lineage_ingest_ns
                    .fetch_add(t_lin.elapsed().as_nanos() as u64, Ordering::Relaxed);

                if let Some((cand_idx, Some(plan), (parent_source_id, matched_key))) = &chosen_match
                {
                    let cand = &candidates[*cand_idx];
                    let chain_parent_key = self.telemetry.record_chain_batch(&ChainBatchEvent {
                        parent_sql: &plan.parent_sql,
                        parent_table: &plan.parent_table,
                        parent_column: &plan.parent_col_name,
                        child_hash: cand.slot.template_hash,
                        child_template_sql: &cand.slot.template_sql,
                        child_sql: &analyzed.original_sql,
                        child_table: &analyzed.primary_table,
                        child_column: &cand.slot.column_name,
                        batch_keys_len: plan.batch_keys.len() as u64,
                        first_lookup_ns: plan.first_lookup_ns,
                    });
                    if let Some(ns) = plan.first_lookup_ns {
                        self.detector.count_first_lookup(
                            cand.slot.template_hash,
                            cand.slot.slot_id,
                            cand.non_target_params_hash,
                            ns,
                        );
                    }
                    self.running.chain = Some(ChainId::new(
                        &plan.parent_sql,
                        &plan.parent_col_name,
                        cand.slot.template_hash,
                    ));

                    if self.config.mode == ProxyMode::Audit {
                        if let Some(meta) = self.template_meta.get(&cand.slot.template_hash) {
                            for k in plan.batch_keys.iter().skip(1) {
                                self.micro_buffer.insert_tagged(
                                    BufferKey {
                                        template_hash: cand.slot.template_hash,
                                        non_target_params_hash: cand.non_target_params_hash,
                                        result_format_tag,
                                        key: k.clone(),
                                    },
                                    meta.row_desc.clone(),
                                    Vec::new(),
                                    Some(chain_parent_key),
                                );
                            }
                        }
                        return self
                            .passthrough_extended_single_counted(
                                &pipeline,
                                true,
                                Some(SingleCacheCtx {
                                    template_hash: cand.slot.template_hash,
                                    parent_source_id: *parent_source_id,
                                    key: matched_key.clone(),
                                    non_target_hash: cand.non_target_params_hash,
                                }),
                            )
                            .await;
                    }

                    if let Some(meta) = self.batch_meta_unless_quarantined(cand.slot.template_hash) {
                        match self
                            .execute_internal_lateral_batch(BatchDispatchRequest {
                                analyzed,
                                slot: cand.slot,
                                family: plan.family,
                                batch_keys: &plan.batch_keys,
                                other_params: &cand.other_params,
                                other_param_oids: &cand.other_param_oids,
                                client_result_formats: result_formats,
                                expected_orig_row_desc: &meta.row_desc,
                                parent_source_id: plan.parent_source_id,
                                chain_parent_key,
                            })
                            .await?
                        {
                            BatchExecOutcome::Success(first_key_rows) => {
                                self.telemetry
                                    .batch_served_queries_total
                                    .fetch_add(1, Ordering::Relaxed);
                                if first_key_rows.is_empty() {
                                    self.telemetry
                                        .negative_cache_hits_total
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                if tracked_stmt.row_desc.is_none() {
                                    self.update_stmt_row_desc(stmt_name, meta.row_desc.clone());
                                }
                                let t_wr = Instant::now();
                                self.emit_synthetic_extended_response(
                                    &pipeline,
                                    &meta.row_desc,
                                    &first_key_rows,
                                    result_formats,
                                )
                                .await?;
                                self.telemetry.stage_frontend_write_ns.fetch_add(
                                    t_wr.elapsed().as_nanos() as u64,
                                    Ordering::Relaxed,
                                );
                                return Ok(());
                            }
                            BatchExecOutcome::TransientRetryPassthrough => {
                                debug!(
                                    "Transient stale plan/schema invalidated for Extended Query template {}; refreshing via passthrough",
                                    cand.slot.template_hash
                                );
                            }
                            BatchExecOutcome::PermanentFallback => {
                                warn!(
                                    "Batch rewrite failed closed for Extended Query template {}; falling back",
                                    cand.slot.template_hash
                                );
                                self.detector.blacklist_template(cand.slot.template_hash);
                            }
                        }
                    }
                }

                let single_cache_ctx =
                    if let Some((cand_idx, _, (parent_src_id, mkey))) = chosen_match {
                        Some(SingleCacheCtx {
                            template_hash: candidates[cand_idx].slot.template_hash,
                            parent_source_id: parent_src_id,
                            key: mkey,
                            non_target_hash: candidates[cand_idx].non_target_params_hash,
                        })
                    } else if candidates.len() == 1 && candidates[0].candidate_len == 1 {
                        candidates[0].candidate_keys[0].clone().map(|k| SingleCacheCtx {
                            template_hash: candidates[0].slot.template_hash,
                            parent_source_id: 0,
                            key: k,
                            non_target_hash: candidates[0].non_target_params_hash,
                        })
                    } else {
                        None
                    };

                self.passthrough_extended_single_counted(&pipeline, true, single_cache_ctx)
                    .await
            }
        }
    }

    #[inline]
    fn get_stmt(&self, name: &str) -> Option<&Arc<TrackedStatement>> {
        if name.is_empty() {
            self.unnamed_stmt.as_ref()
        } else {
            self.statements.get(name)
        }
    }

    #[inline]
    fn get_stmt_mut(&mut self, name: &str) -> Option<&mut Arc<TrackedStatement>> {
        if name.is_empty() {
            self.unnamed_stmt.as_mut()
        } else {
            self.statements.get_mut(name)
        }
    }

    #[inline]
    fn put_stmt(&mut self, name: &str, st: Arc<TrackedStatement>) {
        if name.is_empty() {
            self.unnamed_stmt = Some(st);
        } else {
            self.statements.insert(name.to_owned(), st);
        }
    }

    #[inline]
    fn remove_stmt(&mut self, name: &str) {
        if name.is_empty() {
            self.unnamed_stmt = None;
        } else {
            self.statements.remove(name);
        }
    }

    fn update_stmt_row_desc(&mut self, name: &str, rd: Arc<RowDescription>) {
        if let Some(existing) = self.get_stmt_mut(name) {
            let mut inner = (**existing).clone();
            inner.row_desc = Some(rd);
            *existing = Arc::new(inner);
        }
    }

    fn update_stmt_synced(&mut self, name: &str) -> Option<(String, Arc<str>, Vec<u32>)> {
        let existing = self.get_stmt_mut(name)?;
        if existing.synced_upstream {
            return None;
        }
        let mut inner = (**existing).clone();
        inner.synced_upstream = true;
        let info = (
            inner.name.clone(),
            inner.sql_arc.clone(),
            inner.declared_param_oids.clone(),
        );
        *existing = Arc::new(inner);
        Some(info)
    }

    fn mark_stmt_already_synced(&mut self, name: &str) {
        if let Some(existing) = self.get_stmt_mut(name) {
            if !existing.synced_upstream {
                let mut inner = (**existing).clone();
                inner.synced_upstream = true;
                *existing = Arc::new(inner);
            }
        }
    }

    fn update_stmt_resolved_oids(&mut self, name: &str, oids: Vec<u32>) {
        if let Some(existing) = self.get_stmt_mut(name) {
            let mut inner = (**existing).clone();
            inner.resolved_param_oids = Some(oids);
            *existing = Arc::new(inner);
        }
    }

    /// Serializes all response frames (`ParseComplete`, `BindComplete`, `RowDescription`, `DataRow`*,
    /// `CommandComplete`, `ReadyForQuery`) into a single reused `BytesMut` and dispatches via ONE `write_all` syscall.
    async fn emit_synthetic_extended_response(
        &mut self,
        pipeline: &[(RawFrame, FrontendMsg)],
        base_row_desc: &RowDescription,
        rows: &[Bytes],
        bind_result_formats: &[i16],
    ) -> Result<(), WireError> {
        self.write_buf.clear();
        self.write_buf.reserve(96 + rows.len() * 64);

        for (_, msg) in pipeline {
            match msg {
                FrontendMsg::Parse { .. } => {
                    encode_parse_complete(&mut self.write_buf);
                }
                FrontendMsg::Bind { .. } => {
                    encode_bind_complete(&mut self.write_buf);
                }
                FrontendMsg::Describe { kind: b'S', name } => {
                    if let Some(st) = self.get_stmt(name).cloned() {
                        let oids = st
                            .resolved_param_oids
                            .as_deref()
                            .unwrap_or(&st.declared_param_oids);
                        encode_parameter_description(oids, &mut self.write_buf);
                        if let Some(rd) = &st.row_desc {
                            encode_row_description(rd, &mut self.write_buf);
                        } else {
                            encode_row_description_with_formats(
                                base_row_desc,
                                &[0],
                                &mut self.write_buf,
                            );
                        }
                    } else {
                        encode_parameter_description(&[], &mut self.write_buf);
                        encode_no_data(&mut self.write_buf);
                    }
                }
                FrontendMsg::Describe { kind: b'P', .. } => {
                    encode_row_description_with_formats(
                        base_row_desc,
                        bind_result_formats,
                        &mut self.write_buf,
                    );
                }
                FrontendMsg::Execute { .. } => {
                    for row in rows {
                        encode_data_row(row, &mut self.write_buf);
                    }
                    encode_command_complete_select(rows.len(), &mut self.write_buf);
                }
                FrontendMsg::Close { kind, name } => {
                    if *kind == b'S' {
                        self.remove_stmt(name);
                    }
                    encode_close_complete(&mut self.write_buf);
                }
                FrontendMsg::Sync => {
                    encode_ready_for_query(self.tx_status, &mut self.write_buf);
                }
                _ => {}
            }
        }

        self.client.write_all(&self.write_buf).await?;
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        Ok(())
    }

    async fn passthrough_extended_single_counted(
        &mut self,
        pipeline: &[(RawFrame, FrontendMsg)],
        capture_lineage: bool,
        cache_single_ctx: Option<SingleCacheCtx>,
    ) -> Result<(), WireError> {
        let t_up = Instant::now();
        self.telemetry
            .backend_queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .passthrough_queries_total
            .fetch_add(1, Ordering::Relaxed);

        let mut upstream_out = BytesMut::with_capacity(512);
        let mut hidden_close_count = 0usize;
        let mut hidden_parse_count = 0usize;
        let mut active_stmt_name = String::new();
        let mut active_result_formats: Vec<i16> = Vec::new();
        let mut parsed_this_turn: Option<String> = None;

        for (raw, msg) in pipeline {
            match msg {
                FrontendMsg::Parse { stmt_name, .. } => {
                    parsed_this_turn = Some(stmt_name.clone());
                    self.mark_stmt_already_synced(stmt_name);
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Bind {
                    stmt_name,
                    result_formats,
                    ..
                } => {
                    active_stmt_name.clone_from(stmt_name);
                    active_result_formats.clone_from(result_formats);
                    if parsed_this_turn.as_deref() != Some(stmt_name.as_str()) {
                        if let Some((n, sql, oids)) = self.update_stmt_synced(stmt_name) {
                            if !n.is_empty() {
                                encode_close(b'S', &n, &mut upstream_out);
                                hidden_close_count += 1;
                            }
                            encode_parse(&n, &sql, &oids, &mut upstream_out);
                            hidden_parse_count += 1;
                        }
                    }
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Describe { kind: b'S', name } => {
                    if parsed_this_turn.as_deref() != Some(name.as_str()) {
                        if let Some((n, sql, oids)) = self.update_stmt_synced(name) {
                            if !n.is_empty() {
                                encode_close(b'S', &n, &mut upstream_out);
                                hidden_close_count += 1;
                            }
                            encode_parse(&n, &sql, &oids, &mut upstream_out);
                            hidden_parse_count += 1;
                        }
                    }
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Close { kind: b'S', name } => {
                    self.remove_stmt(name);
                    raw.encode_into(&mut upstream_out);
                }
                _ => {
                    raw.encode_into(&mut upstream_out);
                }
            }
        }

        self.sleep_sim_rtt().await;
        self.upstream.write_all(&upstream_out).await?;
        self.upstream.flush().await?;

        self.write_buf.clear();
        let mut captured_rd: Option<RowDescription> = None;
        let mut captured_rows: Vec<Bytes> = Vec::new();
        let mut saw_error = false;
        let mut client_wait = Duration::ZERO;

        loop {
            let Some(bframe) = read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
            else {
                return Err(WireError::Protocol(
                    "upstream closed mid-ExtendedQuery".to_owned(),
                ));
            };

            if bframe.tag == b'3' && hidden_close_count > 0 {
                hidden_close_count -= 1;
                continue;
            }
            if bframe.tag == b'1' && hidden_parse_count > 0 {
                hidden_parse_count -= 1;
                continue;
            }

            match bframe.tag {
                b'G' | b'H' | b'W' => {
                    self.telemetry
                        .stage_upstream_exec_ns
                        .fetch_add(t_up.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    return self.relay_timed_copy(bframe, t_up).await;
                }
                b't' => {
                    if let Ok(oids) = parse_parameter_description(&bframe.payload) {
                        self.update_stmt_resolved_oids(&active_stmt_name, oids);
                    }
                }
                b'T' => {
                    if let Ok(rd) = RowDescription::parse(bframe.payload.clone()) {
                        self.update_stmt_row_desc(&active_stmt_name, Arc::new(rd.clone()));
                        captured_rd = Some(rd);
                    }
                }
                b'D' if (capture_lineage || cache_single_ctx.is_some())
                    && captured_rows.len() <= MAX_LINEAGE_ROWS_PER_SOURCE =>
                {
                    captured_rows.push(bframe.payload.clone());
                }
                b'E' => {
                    saw_error = true;
                    if let Some(p_name) = &parsed_this_turn {
                        self.remove_stmt(p_name);
                    }
                }
                b'Z' if !bframe.payload.is_empty() => {
                    self.tx_status = bframe.payload[0];
                    bframe.encode_into(&mut self.write_buf);
                    break;
                }
                _ => {}
            }

            bframe.encode_into(&mut self.write_buf);
            if self.write_buf.len() >= 65536 {
                let t_client = Instant::now();
                self.client.write_all(&self.write_buf).await?;
                client_wait += t_client.elapsed();
                self.write_buf.clear();
            }
        }

        let upstream_time = t_up.elapsed();
        self.telemetry
            .stage_upstream_exec_ns
            .fetch_add(upstream_time.as_nanos() as u64, Ordering::Relaxed);
        self.finish_query(upstream_time.saturating_sub(client_wait).as_nanos() as u64);

        let effective_rd: Option<Arc<RowDescription>> = captured_rd.map(Arc::new).or_else(|| {
            self.get_stmt(&active_stmt_name)
                .and_then(|st| st.row_desc.clone())
                .map(|rd| Arc::new(rd.with_result_formats(&active_result_formats)))
        });
        if let (Some(pool), Some(rd), true) = (&self.pool, &effective_rd, capture_lineage && !saw_error) {
            if let Some(st) = self.get_stmt(&active_stmt_name) {
                pool.publish(&st.label_sql, st.analysis.primary_table(), rd, &captured_rows);
            }
        }

        let t_wr = Instant::now();
        if !self.write_buf.is_empty() {
            self.client.write_all(&self.write_buf).await?;
        }
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        self.telemetry
            .stage_frontend_write_ns
            .fetch_add(t_wr.elapsed().as_nanos() as u64, Ordering::Relaxed);

        if !saw_error {
            if let Some(rd_arc) = effective_rd {
                let t_lin = Instant::now();
                let (origin_sql, primary_table): (Arc<str>, String) = self
                    .get_stmt(&active_stmt_name)
                    .map(|st| (st.label_sql.clone(), st.analysis.primary_table().to_owned()))
                    .unwrap_or_else(|| (Arc::from(""), String::new()));

                let link = cache_single_ctx.as_ref().and_then(|ctx| {
                    if ctx.parent_source_id != 0 {
                        Some((ctx.template_hash, ctx.parent_source_id))
                    } else {
                        None
                    }
                });
                if capture_lineage && !captured_rows.is_empty() {
                    self.close_loops_before_write(link.is_some(), captured_rows.len());
                    self.detector.record_result_rows(
                        &origin_sql,
                        &primary_table,
                        &rd_arc,
                        &captured_rows,
                        link,
                    );
                }
                if let Some(ctx) = cache_single_ctx {
                    self.template_meta.insert(
                        ctx.template_hash,
                        TemplateMeta {
                            row_desc: rd_arc.clone(),
                        },
                    );
                    if captured_rows.len() <= MAX_LINEAGE_ROWS_PER_SOURCE {
                        self.micro_buffer.insert(
                            BufferKey {
                                template_hash: ctx.template_hash,
                                non_target_params_hash: ctx.non_target_hash,
                                result_format_tag: compute_result_format_tag(
                                    &active_result_formats,
                                ),
                                key: ctx.key,
                            },
                            rd_arc,
                            captured_rows,
                        );
                    }
                }
                self.telemetry
                    .stage_lineage_ingest_ns
                    .fetch_add(t_lin.elapsed().as_nanos() as u64, Ordering::Relaxed);
            }
        }

        Ok(())
    }

    async fn passthrough_extended_pipeline(
        &mut self,
        pipeline: &[(RawFrame, FrontendMsg)],
    ) -> Result<(), WireError> {
        let mut upstream_out = BytesMut::with_capacity(512);
        let mut hidden_close_count = 0usize;
        let mut hidden_parse_count = 0usize;
        let mut execute_count = 0u64;
        let mut ends_with_sync = false;
        let mut ends_with_terminate = false;
        let mut expected_flush_completions = 0usize;
        let mut should_invalidate = false;
        let mut mutates_session = false;
        let mut wrote = false;
        let mut combined_hygiene = PlanHygieneAction::None;
        let mut pending_describe_stmts: VecDeque<String> = VecDeque::new();

        for (raw, msg) in pipeline {
            match msg {
                FrontendMsg::Parse {
                    stmt_name,
                    query,
                    param_oids,
                } => {
                    let split = self.split_comments(query);
                    let clean = split.as_ref().map_or(query.as_str(), |(clean, _)| clean);
                    let analysis = analyze_sql_cached(clean, self.usage());
                    wrote |= is_write_in_loop(&analysis);
                    if let StatementAnalysis::FailClosed {
                        invalidate_buffer,
                        mutates_session_state,
                        plan_hygiene,
                        ..
                    } = analysis.as_ref()
                    {
                        if *invalidate_buffer {
                            should_invalidate = true;
                        }
                        if *mutates_session_state {
                            mutates_session = true;
                        }
                        match plan_hygiene {
                            PlanHygieneAction::ResetAllPlans => {
                                combined_hygiene = PlanHygieneAction::ResetAllPlans;
                            }
                            PlanHygieneAction::DeallocateOne(target)
                                if !matches!(combined_hygiene, PlanHygieneAction::ResetAllPlans) =>
                            {
                                combined_hygiene = PlanHygieneAction::DeallocateOne(target.clone());
                            }
                            _ => {}
                        }
                    }
                    let sql_arc: Arc<str> = Arc::from(query.as_str());
                    let (label_sql, origin) = match split {
                        Some((clean, origin)) => (Arc::from(clean), origin),
                        None => (sql_arc.clone(), None),
                    };
                    self.put_stmt(
                        stmt_name,
                        Arc::new(TrackedStatement {
                            name: stmt_name.clone(),
                            sql_arc,
                            label_sql,
                            origin,
                            analysis,
                            declared_param_oids: param_oids.clone(),
                            resolved_param_oids: None,
                            row_desc: None,
                            synced_upstream: true,
                        }),
                    );
                    expected_flush_completions += 1;
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Bind { stmt_name, .. } => {
                    if let Some(st) = self.get_stmt(stmt_name) {
                        wrote |= is_write_in_loop(&st.analysis);
                        if let StatementAnalysis::FailClosed {
                            invalidate_buffer,
                            mutates_session_state,
                            plan_hygiene,
                            ..
                        } = st.analysis.as_ref()
                        {
                            if *invalidate_buffer {
                                should_invalidate = true;
                            }
                            if *mutates_session_state {
                                mutates_session = true;
                            }
                            if matches!(plan_hygiene, PlanHygieneAction::ResetAllPlans) {
                                combined_hygiene = PlanHygieneAction::ResetAllPlans;
                            }
                        }
                    } else {
                        should_invalidate = true;
                    }
                    if let Some((n, sql, oids)) = self.update_stmt_synced(stmt_name) {
                        if !n.is_empty() {
                            encode_close(b'S', &n, &mut upstream_out);
                            hidden_close_count += 1;
                        }
                        encode_parse(&n, &sql, &oids, &mut upstream_out);
                        hidden_parse_count += 1;
                    }
                    expected_flush_completions += 1;
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Describe { kind, name } => {
                    if *kind == b'S' {
                        pending_describe_stmts.push_back(name.clone());
                        if let Some((n, sql, oids)) = self.update_stmt_synced(name) {
                            if !n.is_empty() {
                                encode_close(b'S', &n, &mut upstream_out);
                                hidden_close_count += 1;
                            }
                            encode_parse(&n, &sql, &oids, &mut upstream_out);
                            hidden_parse_count += 1;
                        }
                        expected_flush_completions += 2;
                    } else {
                        expected_flush_completions += 1;
                    }
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Execute { .. } => {
                    execute_count += 1;
                    expected_flush_completions += 1;
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Close { kind, name } => {
                    if *kind == b'S' {
                        self.remove_stmt(name);
                    }
                    expected_flush_completions += 1;
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Sync => {
                    ends_with_sync = true;
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Flush => {
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Terminate => {
                    ends_with_terminate = true;
                    raw.encode_into(&mut upstream_out);
                }
                FrontendMsg::Query { .. } | FrontendMsg::Other { .. } => {
                    should_invalidate = true;
                    mutates_session = true;
                    raw.encode_into(&mut upstream_out);
                }
            }
        }

        if should_invalidate
            || mutates_session
            || !matches!(combined_hygiene, PlanHygieneAction::None)
        {
            self.apply_fail_closed_barriers(should_invalidate, mutates_session, &combined_hygiene);
            self.telemetry
                .fail_closed_total
                .fetch_add(1, Ordering::Relaxed);
        }
        if wrote {
            self.note_write();
        }
        if execute_count > 0 {
            self.telemetry
                .frontend_queries_total
                .fetch_add(execute_count, Ordering::Relaxed);
            self.telemetry
                .backend_queries_total
                .fetch_add(execute_count, Ordering::Relaxed);
            self.telemetry
                .passthrough_queries_total
                .fetch_add(execute_count, Ordering::Relaxed);
        }

        let t_up = Instant::now();
        self.sleep_sim_rtt().await;
        self.upstream.write_all(&upstream_out).await?;
        self.upstream.flush().await?;

        if ends_with_terminate {
            return Ok(());
        }

        self.write_buf.clear();
        let mut seen_completions = 0usize;

        if ends_with_sync {
            loop {
                let Some(bframe) =
                    read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
                else {
                    return Err(WireError::Protocol(
                        "upstream closed before Sync ReadyForQuery".to_owned(),
                    ));
                };
                if bframe.tag == b'3' && hidden_close_count > 0 {
                    hidden_close_count -= 1;
                    continue;
                }
                if bframe.tag == b'1' && hidden_parse_count > 0 {
                    hidden_parse_count -= 1;
                    continue;
                }
                if matches!(bframe.tag, b'G' | b'H' | b'W') {
                    return self.relay_timed_copy(bframe, t_up).await;
                }
                self.capture_queued_describe_metadata(&mut pending_describe_stmts, &bframe);
                if bframe.tag == b'Z' && !bframe.payload.is_empty() {
                    self.tx_status = bframe.payload[0];
                    bframe.encode_into(&mut self.write_buf);
                    break;
                }
                bframe.encode_into(&mut self.write_buf);
            }
        } else {
            while seen_completions < expected_flush_completions + hidden_parse_count + hidden_close_count {
                let Some(bframe) =
                    read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
                else {
                    return Err(WireError::Protocol(
                        "upstream closed during Flush relay".to_owned(),
                    ));
                };
                if bframe.tag == b'3' && hidden_close_count > 0 {
                    hidden_close_count -= 1;
                    continue;
                }
                if bframe.tag == b'1' && hidden_parse_count > 0 {
                    hidden_parse_count -= 1;
                    continue;
                }
                if matches!(bframe.tag, b'G' | b'H' | b'W') {
                    return self.relay_timed_copy(bframe, t_up).await;
                }
                self.capture_queued_describe_metadata(&mut pending_describe_stmts, &bframe);
                match bframe.tag {
                    b'1' | b'2' | b'3' | b't' | b'T' | b'n' | b'C' | b'I' | b's' => {
                        seen_completions += 1;
                    }
                    b'E' => {
                        bframe.encode_into(&mut self.write_buf);
                        break;
                    }
                    _ => {}
                }
                bframe.encode_into(&mut self.write_buf);
            }
        }
        self.finish_query(t_up.elapsed().as_nanos() as u64);

        if !self.write_buf.is_empty() {
            self.client.write_all(&self.write_buf).await?;
        }
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        Ok(())
    }

    fn capture_queued_describe_metadata(
        &mut self,
        pending: &mut VecDeque<String>,
        bframe: &RawFrame,
    ) {
        let Some(name) = pending.front() else {
            return;
        };
        match bframe.tag {
            b't' => {
                if let Ok(oids) = parse_parameter_description(&bframe.payload) {
                    let target = name.clone();
                    self.update_stmt_resolved_oids(&target, oids);
                }
            }
            b'T' => {
                if let Ok(rd) = RowDescription::parse(bframe.payload.clone()) {
                    let target = pending.pop_front().expect("checked front");
                    let rd_arc = Arc::new(rd);
                    self.update_stmt_row_desc(&target, rd_arc.clone());
                    if let Some(st) = self.get_stmt(&target) {
                        if let (StatementAnalysis::Eligible(el), Some(oids)) =
                            (st.analysis.as_ref(), &st.resolved_param_oids)
                        {
                            self.describe_cache.insert(
                                el.sql_hash,
                                DescribeMeta {
                                    param_oids: oids.clone(),
                                    row_desc: rd_arc,
                                },
                            );
                        }
                    }
                }
            }
            b'n' => {
                pending.pop_front();
            }
            _ => {}
        }
    }

    async fn execute_internal_lateral_batch(
        &mut self,
        req: BatchDispatchRequest<'_>,
    ) -> Result<BatchExecOutcome, WireError> {
        if req.batch_keys.is_empty() || self.tx_status == b'E' {
            return Ok(BatchExecOutcome::PermanentFallback);
        }

        let t_up = Instant::now();
        let compat = self.config.pgbouncer_compat;

        // 1A. Generic-plan-safe `LIMIT` specialization: bind a validated small positive integer
        // `LIMIT $N` as an inlined literal in a dedicated backend statement (`..._l<n>`), so the
        // planner never chooses a generic plan without knowing the LIMIT value.
        let mut inline_limit = resolve_inline_limit(
            req.analyzed,
            req.slot,
            req.other_params,
            req.other_param_oids,
        )
        .filter(|(n, _)| *n <= self.config.inline_limit_max);
        let mut batch_stmt_name: Arc<str> = match inline_limit {
            Some((n, _)) => req.slot.limit_specialized_stmt_name(req.family, n),
            None => req.slot.batch_stmt_name(req.family).clone(),
        };
        let mut already_prepared = self.prepared_batch_stmts.contains(&batch_stmt_name);
        let need_parse = compat || !already_prepared;

        let mut rewritten_sql: Option<Arc<str>> = None;
        if need_parse {
            if let Some((n, _)) = inline_limit {
                let cached = if compat {
                    self.compat_sql_cache.get(&batch_stmt_name).cloned()
                } else {
                    None
                };
                rewritten_sql = cached.or_else(|| {
                    req.analyzed.limit_param_index.and_then(|lidx| {
                        req.slot
                            .lateral_sql_with_inline_limit(req.family, lidx, n)
                            .map(Arc::<str>::from)
                    })
                });
                if rewritten_sql.is_none() {
                    // Specialization not expressible: fall back to the parameterized statement.
                    inline_limit = None;
                    batch_stmt_name = req.slot.batch_stmt_name(req.family).clone();
                    already_prepared = self.prepared_batch_stmts.contains(&batch_stmt_name);
                }
            }
            if rewritten_sql.is_none() && (compat || !already_prepared) {
                let Some(generic_sql) = req.slot.lateral_sql(req.family) else {
                    return Ok(BatchExecOutcome::PermanentFallback);
                };
                rewritten_sql = Some(generic_sql.clone());
            }
        }
        let need_parse = compat || !already_prepared;
        if compat && inline_limit.is_some() {
            if let Some(sql) = &rewritten_sql {
                if self.compat_sql_cache.len() >= COMPAT_SQL_CACHE_CAP {
                    self.compat_sql_cache.clear();
                }
                self.compat_sql_cache
                    .entry(batch_stmt_name.clone())
                    .or_insert_with(|| sql.clone());
            }
        }
        let skip_pos = inline_limit.map(|(_, pos)| pos);

        let Some(encoded_key_array) = encode_pg_compact_array(req.family, req.batch_keys) else {
            return Ok(BatchExecOutcome::PermanentFallback);
        };

        let kept = req.other_params.len() - usize::from(skip_pos.is_some());
        let mut batch_param_oids = Vec::with_capacity(1 + kept);
        batch_param_oids.push(req.family.batch_array_oid());
        let mut batch_param_formats = Vec::with_capacity(1 + kept);
        batch_param_formats.push(0i16);
        let mut batch_params = Vec::with_capacity(1 + kept);
        batch_params.push(Some(encoded_key_array));
        for (i, (fmt, val)) in req.other_params.iter().enumerate() {
            if Some(i) == skip_pos {
                continue;
            }
            batch_param_oids.push(req.other_param_oids.get(i).copied().unwrap_or(0));
            batch_param_formats.push(*fmt);
            batch_params.push(val.clone());
        }

        let num_orig_cols = req.expected_orig_row_desc.fields.len();
        let (col0_format, batch_result_formats): (i16, Vec<i16>) = match req.client_result_formats {
            [] | [0] => (0, vec![0]),
            [1] => (1, vec![1]),
            per_col => {
                let mut v = Vec::with_capacity(1 + num_orig_cols);
                v.push(0);
                for idx in 0..num_orig_cols {
                    v.push(resolve_format_code(per_col, idx));
                }
                (0, v)
            }
        };

        let protect_with_savepoint = self.tx_status == b'T';
        // `--pgbouncer-compat`: unnamed statement + unnamed portal only (nothing outlives Sync).
        let (stmt_ref, portal_ref): (&str, &str) = if compat {
            ("", "")
        } else {
            (&batch_stmt_name, INTERNAL_BATCH_PORTAL)
        };

        debug!(
            "Dispatching Rowtrap LATERAL batch ({} keys, stmt={}, prepared={}, compat={}, inline_limit={:?}, sp={})",
            req.batch_keys.len(),
            batch_stmt_name,
            already_prepared,
            compat,
            inline_limit.map(|(n, _)| n),
            protect_with_savepoint,
        );

        let sql_len = rewritten_sql.as_ref().map_or(0, |s| s.len());
        let mut upstream_out = BytesMut::with_capacity(320 + sql_len);
        if protect_with_savepoint {
            encode_simple_query("SAVEPOINT __rowtrap_sp", &mut upstream_out);
        }
        // Piggyback Close('S') for LRU-evicted specialized statements (CloseComplete is ignored).
        for evicted in self.pending_stmt_closes.drain(..) {
            encode_close(b'S', &evicted, &mut upstream_out);
        }
        if !compat && !already_prepared {
            // Idempotent Close('S') prevents 42P05 collisions after DISCARD PLANS or schema eviction
            encode_close(b'S', stmt_ref, &mut upstream_out);
        }
        if need_parse {
            if let Some(sql) = &rewritten_sql {
                encode_parse(stmt_ref, sql, &batch_param_oids, &mut upstream_out);
            }
        }
        encode_bind(
            portal_ref,
            stmt_ref,
            &batch_param_formats,
            &batch_params,
            &batch_result_formats,
            &mut upstream_out,
        );
        if !already_prepared {
            // Verify schema compatibility once upon initial statement preparation
            encode_describe(b'P', portal_ref, &mut upstream_out);
        }
        encode_execute(portal_ref, 0, &mut upstream_out);
        encode_close(b'P', portal_ref, &mut upstream_out);
        encode_sync(&mut upstream_out);
        if protect_with_savepoint {
            encode_simple_query("RELEASE SAVEPOINT __rowtrap_sp", &mut upstream_out);
        }

        self.telemetry
            .backend_queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .batch_queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .prefetched_keys_total
            .fetch_add(req.batch_keys.len() as u64, Ordering::Relaxed);

        self.sleep_sim_rtt().await;
        self.upstream.write_all(&upstream_out).await?;
        self.upstream.flush().await?;

        let mut buckets: Vec<Vec<Bytes>> = vec![Vec::new(); req.batch_keys.len()];
        let mut all_stripped_rows: Vec<Bytes> = Vec::new();
        let mut async_passthrough = BytesMut::new();
        let mut saw_error = false;
        let mut error_sqlstate: Option<[u8; 5]> = None;
        let mut saw_parse_complete = false;
        let mut schema_mismatch = false;
        let mut savepoint_established = false;

        let expected_z_count = if protect_with_savepoint { 3usize } else { 1usize };
        let batch_z_phase = if protect_with_savepoint { 1usize } else { 0usize };
        let mut z_phase = 0usize;

        loop {
            let Some(bframe) = read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
            else {
                return Err(WireError::Protocol(
                    "upstream closed during internal batch execution".to_owned(),
                ));
            };

            if bframe.tag == b'Z' && !bframe.payload.is_empty() {
                self.tx_status = bframe.payload[0];
                if protect_with_savepoint && z_phase == 0 && self.tx_status == b'T' {
                    savepoint_established = true;
                }
                z_phase += 1;
                if z_phase >= expected_z_count {
                    break;
                }
                continue;
            }

            if z_phase != batch_z_phase {
                // Frame belongs to internal SAVEPOINT or RELEASE SAVEPOINT wrapper; preserve async notifications
                if matches!(bframe.tag, b'A' | b'S') {
                    encode_raw_frame(bframe.tag, &bframe.payload, &mut async_passthrough);
                }
                continue;
            }

            match bframe.tag {
                b'1' => {
                    saw_parse_complete = true;
                }
                b'2' | b'3' | b'C' => {}
                b'T' => match RowDescription::parse(bframe.payload) {
                    Ok(batch_rd) => {
                        if batch_rd.fields.len() != num_orig_cols + 1
                            || batch_rd.fields[0].name != "__rowtrap_idx"
                        {
                            schema_mismatch = true;
                        } else {
                            for i in 0..num_orig_cols {
                                if batch_rd.fields[i + 1].type_oid
                                    != req.expected_orig_row_desc.fields[i].type_oid
                                {
                                    schema_mismatch = true;
                                    break;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        schema_mismatch = true;
                    }
                },
                b'D' => {
                    if !saw_error && !schema_mismatch {
                        match strip_first_column_from_datarow(&bframe.payload, col0_format) {
                            Ok((ordinal, stripped))
                                if ordinal >= 1
                                    && (ordinal as usize) <= req.batch_keys.len()
                                    && stripped.len() >= 2
                                    && (i16::from_be_bytes([stripped[0], stripped[1]]) as usize)
                                        == num_orig_cols =>
                            {
                                if all_stripped_rows.len() < MAX_LINEAGE_ROWS_PER_SOURCE {
                                    all_stripped_rows.push(stripped.clone());
                                }
                                buckets[(ordinal - 1) as usize].push(stripped);
                            }
                            _ => {
                                schema_mismatch = true;
                            }
                        }
                    }
                }
                b'E' => {
                    saw_error = true;
                    if error_sqlstate.is_none() {
                        error_sqlstate = parse_error_sqlstate(&bframe.payload);
                    }
                }
                b'N' | b'A' | b'S' => {
                    encode_raw_frame(bframe.tag, &bframe.payload, &mut async_passthrough);
                }
                _ => {}
            }
        }

        let batch_elapsed = t_up.elapsed();
        self.telemetry
            .stage_upstream_exec_ns
            .fetch_add(batch_elapsed.as_nanos() as u64, Ordering::Relaxed);
        debug!(
            "Rowtrap LATERAL batch {} completed in {}us ({} keys, prepared={}, error={}, schema_mismatch={})",
            batch_stmt_name,
            batch_elapsed.as_micros(),
            req.batch_keys.len(),
            already_prepared,
            saw_error,
            schema_mismatch
        );

        if saw_error || schema_mismatch {
            if protect_with_savepoint && savepoint_established && self.tx_status == b'E' {
                let mut sp_recover = BytesMut::with_capacity(96);
                encode_simple_query(
                    "ROLLBACK TO SAVEPOINT __rowtrap_sp; RELEASE SAVEPOINT __rowtrap_sp",
                    &mut sp_recover,
                );
                self.upstream.write_all(&sp_recover).await?;
                self.upstream.flush().await?;
                loop {
                    let Some(f) =
                        read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
                    else {
                        return Err(WireError::Protocol(
                            "upstream closed during savepoint recovery".to_owned(),
                        ));
                    };
                    if matches!(f.tag, b'A' | b'S') {
                        encode_raw_frame(f.tag, &f.payload, &mut async_passthrough);
                    }
                    if f.tag == b'Z' && !f.payload.is_empty() {
                        self.tx_status = f.payload[0];
                        break;
                    }
                }
            }

            if !compat && (already_prepared || saw_parse_complete) && self.tx_status != b'E' {
                let mut cleanup = BytesMut::with_capacity(64);
                encode_close(b'S', &batch_stmt_name, &mut cleanup);
                encode_sync(&mut cleanup);
                self.upstream.write_all(&cleanup).await?;
                self.upstream.flush().await?;
                loop {
                    let Some(f) =
                        read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
                    else {
                        break;
                    };
                    if matches!(f.tag, b'A' | b'S') {
                        encode_raw_frame(f.tag, &f.payload, &mut async_passthrough);
                    }
                    if f.tag == b'Z' && !f.payload.is_empty() {
                        self.tx_status = f.payload[0];
                        break;
                    }
                }
            }

            if !async_passthrough.is_empty() {
                self.client.write_all(&async_passthrough).await?;
                if self.client.is_tls() {
                    self.client.flush().await?;
                }
            }

            self.prepared_batch_stmts.remove(&batch_stmt_name);
            self.limit_stmt_lru.retain(|n| *n != batch_stmt_name);
            self.compat_sql_cache.remove(&batch_stmt_name);
            self.invalidate_cached_schema_for_sql(req.analyzed.sql_hash, req.slot.template_hash);
            let _ = self.micro_buffer.clear();

            // Automatic rewrite circuit breaker: >= 3 consecutive unexpected backend failures
            // quarantine this template to fail-closed passthrough process-wide.
            if self
                .telemetry
                .control
                .record_template_failure(req.slot.template_hash)
            {
                warn!(
                    "Rowtrap circuit breaker quarantined template {:016x} after repeated batch rewrite failures (sqlstate={:?}, schema_mismatch={})",
                    req.slot.template_hash,
                    error_sqlstate.map(|c| String::from_utf8_lossy(&c).into_owned()),
                    schema_mismatch
                );
            }

            let is_transient = schema_mismatch
                || matches!(
                    error_sqlstate.as_ref(),
                    Some(b"0A000" | b"26000")
                );
            return Ok(if is_transient {
                BatchExecOutcome::TransientRetryPassthrough
            } else {
                BatchExecOutcome::PermanentFallback
            });
        }

        if !async_passthrough.is_empty() {
            self.client.write_all(&async_passthrough).await?;
            if self.client.is_tls() {
                self.client.flush().await?;
            }
        }

        if !already_prepared {
            self.prepared_batch_stmts.insert(batch_stmt_name.clone());
        }
        if inline_limit.is_some() {
            self.touch_limit_specialized(&batch_stmt_name);
            self.telemetry
                .limit_specialized_batches_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.telemetry
            .control
            .record_template_success(req.slot.template_hash);

        let t_lin = Instant::now();
        let formatted_orig_rd = Arc::new(
            req.expected_orig_row_desc
                .with_result_formats(req.client_result_formats),
        );

        if !all_stripped_rows.is_empty() {
            self.detector.record_result_rows(
                &req.analyzed.original_sql,
                &req.analyzed.primary_table,
                &formatted_orig_rd,
                &all_stripped_rows,
                if req.parent_source_id != 0 {
                    Some((req.slot.template_hash, req.parent_source_id))
                } else {
                    None
                },
            );
        }

        let non_target_hash = hash_non_target_params(req.other_params);
        let result_format_tag = compute_result_format_tag(req.client_result_formats);

        let mut iter = buckets.into_iter();
        let first_rows = iter.next().unwrap_or_default();

        self.micro_buffer.insert_tagged(
            BufferKey {
                template_hash: req.slot.template_hash,
                non_target_params_hash: non_target_hash,
                result_format_tag,
                key: req.batch_keys[0].clone(),
            },
            formatted_orig_rd.clone(),
            first_rows.clone(),
            Some(req.chain_parent_key),
        );

        for (key, rows) in req.batch_keys[1..].iter().zip(iter) {
            self.micro_buffer.insert_tagged(
                BufferKey {
                    template_hash: req.slot.template_hash,
                    non_target_params_hash: non_target_hash,
                    result_format_tag,
                    key: key.clone(),
                },
                formatted_orig_rd.clone(),
                rows,
                Some(req.chain_parent_key),
            );
        }

        self.telemetry
            .stage_lineage_ingest_ns
            .fetch_add(t_lin.elapsed().as_nanos() as u64, Ordering::Relaxed);

        Ok(BatchExecOutcome::Success(first_rows))
    }

    async fn forward_raw_until_ready(&mut self, frames: &[RawFrame]) -> Result<(), WireError> {
        let mut out = BytesMut::new();
        for f in frames {
            f.encode_into(&mut out);
        }
        let t_up = Instant::now();
        self.sleep_sim_rtt().await;
        self.upstream.write_all(&out).await?;
        self.upstream.flush().await?;

        self.write_buf.clear();
        loop {
            let Some(bframe) = read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
            else {
                return Ok(());
            };
            if matches!(bframe.tag, b'G' | b'H' | b'W') {
                return self.relay_timed_copy(bframe, t_up).await;
            }
            if bframe.tag == b'Z' && !bframe.payload.is_empty() {
                self.tx_status = bframe.payload[0];
                bframe.encode_into(&mut self.write_buf);
                break;
            }
            bframe.encode_into(&mut self.write_buf);
        }
        self.finish_query(t_up.elapsed().as_nanos() as u64);
        self.client.write_all(&self.write_buf).await?;
        if self.client.is_tls() {
            self.client.flush().await?;
        }
        Ok(())
    }

    /// A `COPY` counts with everything it waited for, the client included, so that the share of the
    /// other queries is never overstated.
    async fn relay_timed_copy(&mut self, first: RawFrame, t_up: Instant) -> Result<(), WireError> {
        let result = self.relay_copy_subprotocol(first).await;
        self.finish_query(t_up.elapsed().as_nanos() as u64);
        result
    }

    /// Dedicated streaming passthrough for PostgreSQL `COPY` subprotocol (`CopyInResponse 'G'`,
    /// `CopyOutResponse 'H'`, and `CopyBothResponse 'W'`), returning cleanly upon `ReadyForQuery ('Z')`.
    async fn relay_copy_subprotocol(
        &mut self,
        initial_copy_frame: RawFrame,
    ) -> Result<(), WireError> {
        let _ = self.micro_buffer.clear();
        let _ = self.detector.clear_all_lineage();
        self.sync_ttl_and_demotion_telemetry();

        let copy_mode = initial_copy_frame.tag;
        initial_copy_frame.encode_into(&mut self.write_buf);
        self.client.write_all(&self.write_buf).await?;
        self.client.flush().await?;
        self.write_buf.clear();

        match copy_mode {
            b'G' => {
                // COPY ... FROM STDIN: stream frontend CopyData ('d') until CopyDone ('c') or CopyFail ('f'),
                // while also watching for early backend ErrorResponse ('E') / ReadyForQuery ('Z').
                let mut up_buf = BytesMut::with_capacity(32 * 1024);
                let mut backend_finished = false;
                loop {
                    tokio::select! {
                        fe_res = read_raw_frame(&mut self.client, &mut self.client_buf) => {
                            let Some(fframe) = fe_res? else {
                                return Err(WireError::Protocol("client closed mid-COPY FROM STDIN".to_owned()));
                            };
                            let is_done = matches!(fframe.tag, b'c' | b'f');
                            fframe.encode_into(&mut up_buf);
                            if is_done || up_buf.len() >= 32 * 1024 || self.client_buf.is_empty() {
                                self.upstream.write_all(&up_buf).await?;
                                up_buf.clear();
                                if is_done {
                                    self.upstream.flush().await?;
                                    break;
                                }
                            }
                        }
                        be_res = read_raw_frame(&mut self.upstream, &mut self.upstream_buf) => {
                            let Some(bframe) = be_res? else {
                                return Err(WireError::Protocol("upstream closed mid-COPY FROM STDIN".to_owned()));
                            };
                            if bframe.tag == b'Z' && !bframe.payload.is_empty() {
                                self.tx_status = bframe.payload[0];
                                backend_finished = true;
                            }
                            bframe.encode_into(&mut self.write_buf);
                            self.client.write_all(&self.write_buf).await?;
                            self.client.flush().await?;
                            self.write_buf.clear();
                            if backend_finished {
                                return Ok(());
                            }
                        }
                    }
                }

                // Drain backend completion frames (`CommandComplete 'C'` / `ErrorResponse 'E'` -> `ReadyForQuery 'Z'`)
                self.write_buf.clear();
                loop {
                    let Some(bframe) =
                        read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
                    else {
                        return Err(WireError::Protocol(
                            "upstream closed before COPY FROM STDIN ReadyForQuery".to_owned(),
                        ));
                    };
                    if bframe.tag == b'Z' && !bframe.payload.is_empty() {
                        self.tx_status = bframe.payload[0];
                        bframe.encode_into(&mut self.write_buf);
                        break;
                    }
                    bframe.encode_into(&mut self.write_buf);
                    if self.write_buf.len() >= 65536 {
                        self.client.write_all(&self.write_buf).await?;
                        self.write_buf.clear();
                    }
                }
                if !self.write_buf.is_empty() {
                    self.client.write_all(&self.write_buf).await?;
                }
                self.client.flush().await?;
                Ok(())
            }
            b'H' => {
                // COPY ... TO STDOUT: stream backend CopyData ('d') and CopyDone ('c') until ReadyForQuery ('Z')
                self.write_buf.clear();
                loop {
                    let Some(bframe) =
                        read_raw_frame(&mut self.upstream, &mut self.upstream_buf).await?
                    else {
                        return Err(WireError::Protocol(
                            "upstream closed mid-COPY TO STDOUT".to_owned(),
                        ));
                    };
                    if bframe.tag == b'Z' && !bframe.payload.is_empty() {
                        self.tx_status = bframe.payload[0];
                        bframe.encode_into(&mut self.write_buf);
                        break;
                    }
                    bframe.encode_into(&mut self.write_buf);
                    if self.write_buf.len() >= 65536 {
                        self.client.write_all(&self.write_buf).await?;
                        self.write_buf.clear();
                    }
                }
                if !self.write_buf.is_empty() {
                    self.client.write_all(&self.write_buf).await?;
                }
                self.client.flush().await?;
                Ok(())
            }
            _ => {
                // CopyBothResponse ('W'): full-duplex relay until ReadyForQuery ('Z') or stream close
                let mut up_buf = BytesMut::with_capacity(16 * 1024);
                loop {
                    tokio::select! {
                        fe_res = read_raw_frame(&mut self.client, &mut self.client_buf) => {
                            let Some(fframe) = fe_res? else {
                                return Ok(());
                            };
                            fframe.encode_into(&mut up_buf);
                            self.upstream.write_all(&up_buf).await?;
                            self.upstream.flush().await?;
                            up_buf.clear();
                        }
                        be_res = read_raw_frame(&mut self.upstream, &mut self.upstream_buf) => {
                            let Some(bframe) = be_res? else {
                                return Ok(());
                            };
                            let is_ready = bframe.tag == b'Z' && !bframe.payload.is_empty();
                            if is_ready {
                                self.tx_status = bframe.payload[0];
                            }
                            self.write_buf.clear();
                            bframe.encode_into(&mut self.write_buf);
                            self.client.write_all(&self.write_buf).await?;
                            self.client.flush().await?;
                            if is_ready {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
    }
}

struct TimerEntry {
    deadline: Instant,
    seq: u64,
    tx: tokio::sync::oneshot::Sender<()>,
}

impl PartialEq for TimerEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.seq == other.seq
    }
}
impl Eq for TimerEntry {}
impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deadline, self.seq).cmp(&(other.deadline, other.seq))
    }
}

async fn precise_async_sleep(duration: Duration) {
    static TIMER_TX: OnceLock<mpsc::Sender<(Instant, tokio::sync::oneshot::Sender<()>)>> =
        OnceLock::new();

    let sender = TIMER_TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<(Instant, tokio::sync::oneshot::Sender<()>)>();
        std::thread::Builder::new()
            .name("rowtrap-rtt-timer".to_owned())
            .spawn(move || {
                let mut heap: BinaryHeap<Reverse<TimerEntry>> = BinaryHeap::new();
                let mut seq = 0u64;
                loop {
                    let now = Instant::now();
                    while let Some(top) = heap.peek() {
                        if top.0.deadline <= now {
                            let Reverse(entry) = heap.pop().expect("peeked");
                            let _ = entry.tx.send(());
                        } else {
                            break;
                        }
                    }

                    match heap.peek() {
                        None => match rx.recv() {
                            Ok((deadline, done_tx)) => {
                                seq += 1;
                                heap.push(Reverse(TimerEntry {
                                    deadline,
                                    seq,
                                    tx: done_tx,
                                }));
                            }
                            Err(_) => break,
                        },
                        Some(Reverse(next_entry)) => {
                            let wait = next_entry
                                .deadline
                                .saturating_duration_since(Instant::now());
                            match rx.recv_timeout(wait) {
                                Ok((deadline, done_tx)) => {
                                    seq += 1;
                                    heap.push(Reverse(TimerEntry {
                                        deadline,
                                        seq,
                                        tx: done_tx,
                                    }));
                                }
                                Err(mpsc::RecvTimeoutError::Timeout) => {}
                                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        }
                    }
                }
            })
            .expect("spawn rowtrap-rtt-timer");
        tx
    });

    let deadline = Instant::now() + duration;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    if sender.send((deadline, done_tx)).is_ok() {
        let _ = done_rx.await;
    }
}

fn extract_simple_slot_candidates<'a>(
    analyzed: &'a AnalyzedSelect,
) -> Vec<ExtractedSlotCandidate<'a>> {
    if analyzed.max_param_index > 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(analyzed.slots.len());
    for slot in &analyzed.slots {
        if let SlotBinding::Literal(lit) = &slot.binding {
            let cands = lit.compact_candidates();
            if !cands.is_empty() {
                let mut arr = [None, None, None];
                let len = cands.len().min(3);
                for (i, ck) in cands.iter().take(len).enumerate() {
                    arr[i] = Some(ck.clone());
                }
                out.push(ExtractedSlotCandidate {
                    slot,
                    candidate_keys: arr,
                    candidate_len: len,
                    other_params: Vec::new(),
                    other_param_oids: Vec::new(),
                    non_target_params_hash: 0,
                });
            }
        }
    }
    out
}

fn extract_extended_slot_candidates<'a>(
    analyzed: &'a AnalyzedSelect,
    stmt: &TrackedStatement,
    param_formats: &[i16],
    params: &[Option<Bytes>],
) -> Vec<ExtractedSlotCandidate<'a>> {
    if params.len() != analyzed.max_param_index {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(analyzed.slots.len());
    for slot in &analyzed.slots {
        match &slot.binding {
            SlotBinding::Placeholder { param_index } => {
                let idx0 = param_index - 1;
                let Some(Some(raw_val)) = params.get(idx0) else {
                    continue;
                };
                let fmt = resolve_format_code(param_formats, idx0);
                let oid = stmt
                    .resolved_param_oids
                    .as_ref()
                    .and_then(|v| v.get(idx0).copied())
                    .or_else(|| stmt.declared_param_oids.get(idx0).copied())
                    .unwrap_or(0);

                let (candidate_keys, candidate_len) = if oid != 0 {
                    match decode_typed_compact(oid, fmt, raw_val, MAX_CANDIDATE_KEY_BYTES) {
                        Some(ck) => ([Some(ck), None, None], 1),
                        None => ([None, None, None], 0),
                    }
                } else if fmt == 0 {
                    decode_untyped_compact_candidates(raw_val)
                } else {
                    ([None, None, None], 0)
                };

                if candidate_len == 0 {
                    continue;
                }

                let extra_count = params.len().saturating_sub(1);
                let mut other_params = Vec::with_capacity(extra_count);
                let mut other_param_oids = Vec::with_capacity(extra_count);
                if extra_count > 0 {
                    for (i, p) in params.iter().enumerate() {
                        if i == idx0 {
                            continue;
                        }
                        other_params.push((resolve_format_code(param_formats, i), p.clone()));
                        let p_oid = stmt
                            .resolved_param_oids
                            .as_ref()
                            .and_then(|v| v.get(i).copied())
                            .or_else(|| stmt.declared_param_oids.get(i).copied())
                            .unwrap_or(0);
                        other_param_oids.push(p_oid);
                    }
                }
                let non_target_params_hash = hash_non_target_params(&other_params);

                out.push(ExtractedSlotCandidate {
                    slot,
                    candidate_keys,
                    candidate_len,
                    other_params,
                    other_param_oids,
                    non_target_params_hash,
                });
            }
            SlotBinding::Literal(lit) if params.is_empty() => {
                let cands = lit.compact_candidates();
                if !cands.is_empty() {
                    let mut arr = [None, None, None];
                    let len = cands.len().min(3);
                    for (i, ck) in cands.iter().take(len).enumerate() {
                        arr[i] = Some(ck.clone());
                    }
                    out.push(ExtractedSlotCandidate {
                        slot,
                        candidate_keys: arr,
                        candidate_len: len,
                        other_params: Vec::new(),
                        other_param_oids: Vec::new(),
                        non_target_params_hash: 0,
                    });
                }
            }
            SlotBinding::Literal(_) => {}
        }
    }
    out
}

#[inline]
fn parse_fast_bind_result_formats(bp: &[u8], bpos: usize) -> Option<(u64, [i16; 32], usize)> {
    if bpos + 2 > bp.len() {
        return None;
    }
    let num_rfmt = i16::from_be_bytes([bp[bpos], bp[bpos + 1]]);
    if !(0..=32).contains(&num_rfmt) {
        return None;
    }
    let n = num_rfmt as usize;
    if bpos + 2 + n * 2 != bp.len() {
        return None;
    }
    let mut stack = [0i16; 32];
    if n == 0 {
        return Some((RESULT_FMT_ALL_TEXT, stack, 0));
    }
    let mut off = bpos + 2;
    for slot in stack.iter_mut().take(n) {
        *slot = i16::from_be_bytes([bp[off], bp[off + 1]]);
        off += 2;
    }
    let tag = compute_result_format_tag(&stack[..n]);
    Some((tag, stack, n))
}

#[inline]
fn peek_fast_describe_exec_sync(buf: &[u8], mut next_off: usize) -> Option<(bool, usize)> {
    let mut has_describe_portal = false;
    if next_off + 7 <= buf.len() && buf[next_off] == b'D' {
        if &buf[next_off..next_off + 7] != b"D\x00\x00\x00\x06P\x00" {
            return None;
        }
        has_describe_portal = true;
        next_off += 7;
    }
    // Expect Execute("", 0): `E` + len(9) + `\0` + max_rows(0) = 10 bytes, followed by Sync: `S` + len(4) = 5 bytes
    if next_off + 15 > buf.len() {
        return None;
    }
    if &buf[next_off..next_off + 10] != b"E\x00\x00\x00\x09\x00\x00\x00\x00\x00" {
        return None;
    }
    next_off += 10;
    if &buf[next_off..next_off + 5] != b"S\x00\x00\x00\x04" {
        return None;
    }
    Some((has_describe_portal, next_off + 5))
}

#[inline]
fn probe_fast_single_param_buffer(
    micro_buffer: &mut MicroBuffer,
    template_hash: u64,
    result_format_tag: u64,
    eff_oid: u32,
    param_fmt: i16,
    param_raw: &[u8],
) -> Option<CompactKey> {
    if eff_oid != 0 {
        let ck = decode_typed_compact_slice(eff_oid, param_fmt, param_raw, MAX_CANDIDATE_KEY_BYTES)?;
        let bkey = BufferKey {
            template_hash,
            non_target_params_hash: 0,
            result_format_tag,
            key: ck,
        };
        if micro_buffer.get_ref(&bkey).is_some() {
            return Some(bkey.key);
        }
        return None;
    }
    if param_fmt != 0
        || param_raw.len() > MAX_CANDIDATE_KEY_BYTES
        || param_raw.contains(&0)
        || std::str::from_utf8(param_raw).is_err()
    {
        return None;
    }
    if let Some(i) = parse_i64_ascii(param_raw) {
        let bkey = BufferKey {
            template_hash,
            non_target_params_hash: 0,
            result_format_tag,
            key: CompactKey::Int(i),
        };
        if micro_buffer.get_ref(&bkey).is_some() {
            return Some(bkey.key);
        }
    }
    if let Some(u) = parse_uuid_ascii_to_bytes(param_raw) {
        let bkey = BufferKey {
            template_hash,
            non_target_params_hash: 0,
            result_format_tag,
            key: CompactKey::Uuid(u),
        };
        if micro_buffer.get_ref(&bkey).is_some() {
            return Some(bkey.key);
        }
    }
    let bkey = BufferKey {
        template_hash,
        non_target_params_hash: 0,
        result_format_tag,
        key: CompactKey::Text(Bytes::copy_from_slice(param_raw)),
    };
    if micro_buffer.get_ref(&bkey).is_some() {
        return Some(bkey.key);
    }
    None
}

struct FastHitReply<'a> {
    client_buf_advance: usize,
    include_parse_complete: bool,
    has_describe_portal: bool,
    result_formats: &'a [i16],
    analyzed: &'a AnalyzedSelect,
    slot: &'a CandidateSlot,
    bkey: BufferKey,
    backfill_stmt_rd_name: Option<&'a str>,
    sample: bool,
}

/// A statement that `Usage::Watch` lets a loop contain, although it makes earlier results stale.
fn is_write_in_loop(analysis: &StatementAnalysis) -> bool {
    matches!(
        analysis,
        StatementAnalysis::FailClosed { reason: FailClosedReason::NonSelectStatement, invalidate_buffer: false, .. }
    )
}

/// A SELECT the purity gate refuses to rewrite (for example because the SQL parser cannot read it)
/// can still be the parent of an N+1. Audit mode never rewrites queries or serves cached rows, so
/// it may track that result set. The active proxy stays strictly fail-closed.
fn fail_closed_rows_are_trackable(mode: ProxyMode, sql: &str, mutates_session_state: bool) -> bool {
    mode == ProxyMode::Audit
        && !mutates_session_state
        && sql
            .trim_start()
            .get(..6)
            .is_some_and(|kw| kw.eq_ignore_ascii_case("select"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::{MicroBuffer, RESULT_FMT_ALL_TEXT};
    use crate::lineage::{MissedSlotQuery, WaterfallDetector};
    use bytes::BufMut;
    use rowtrap_wire::{FieldDescriptor, OID_INT8};

    /// Django's `project_id__in=qs1.union(qs2)`, which the SQL parser cannot read.
    const UNION_PARENT: &str = r#"SELECT "api_check"."id" FROM "api_check" WHERE "api_check"."project_id" IN ((SELECT "U0"."id" FROM "accounts_project" "U0" WHERE "U0"."owner_id" = 1) UNION (SELECT "U0"."project_id" FROM "accounts_member" "U0" WHERE "U0"."user_id" = 1))"#;

    /// Feeds the unparseable parent's rows to the detector exactly when the session would in
    /// `mode`, then runs three child lookups. Returns the parents of the planned batches.
    fn chains_below_union_parent(mode: ProxyMode) -> Vec<(String, String)> {
        let analysis = analyze_sql_cached(UNION_PARENT, Usage::Rewrite);
        assert!(
            matches!(analysis.as_ref(), StatementAnalysis::FailClosed { .. }),
            "parent must be one the purity gate rejects: {analysis:?}"
        );
        let mut detector = WaterfallDetector::new();
        if fail_closed_rows_are_trackable(mode, UNION_PARENT, analysis.mutates_session_state()) {
            let rows: Vec<Bytes> = ["5", "6", "7"]
                .iter()
                .map(|id| {
                    let mut row = BytesMut::new();
                    row.put_i16(1);
                    row.put_i32(id.len() as i32);
                    row.put_slice(id.as_bytes());
                    row.freeze()
                })
                .collect();
            let desc = RowDescription::from_fields(vec![FieldDescriptor {
                name: "id".to_owned(),
                table_oid: 1,
                col_attr_num: 1,
                type_oid: OID_INT8,
                type_size: 8,
                type_modifier: -1,
                format_code: 0,
            }]);
            detector.record_result_rows(
                &Arc::from(UNION_PARENT),
                analysis.primary_table(),
                &desc,
                &rows,
                None,
            );
        }
        let mut buffer = MicroBuffer::default();
        [5, 6, 7]
            .into_iter()
            .filter_map(|id| {
                detector
                    .evaluate_miss_for_slot(
                        &MissedSlotQuery {
                            template_hash: 1,
                            slot_id: 0,
                            child_table: "api_ping",
                            slot_col_name: "owner_id",
                            non_target_params_hash: 0,
                            result_format_tag: RESULT_FMT_ALL_TEXT,
                            candidate_keys: &[CompactKey::Int(id)],
                            has_template_meta: true,
                            is_audit_mode: mode == ProxyMode::Audit,
                        },
                        &mut buffer,
                    )
                    .0
            })
            .map(|plan| (plan.parent_table.to_string(), plan.parent_col_name.to_string()))
            .collect()
    }

    #[test]
    fn plaintext_clients_are_not_offered_channel_binding() {
        let sasl = |names: &str| [AUTH_SASL, names.as_bytes()].concat();
        let both = sasl("SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0");
        assert_eq!(without_channel_binding(&both), Some(sasl("SCRAM-SHA-256\0\0")));
        // Nothing to remove, nothing left, and other authentication messages.
        for payload in [sasl("SCRAM-SHA-256\0\0"), sasl("SCRAM-SHA-256-PLUS\0\0"), vec![0, 0, 0, 0], vec![0, 0, 0, 11, b'r'], vec![]] {
            assert_eq!(without_channel_binding(&payload), None, "{payload:?}");
        }
    }

    #[test]
    fn unparseable_parent_feeds_audit_but_never_the_active_proxy() {
        let audit = chains_below_union_parent(ProxyMode::Audit);
        assert!(!audit.is_empty(), "audit must see the N+1 below the UNION parent");
        assert!(audit.iter().all(|(t, c)| t == "api_check" && c == "id"), "{audit:?}");
        assert!(chains_below_union_parent(ProxyMode::Proxy).is_empty());
    }

    #[test]
    fn only_plain_selects_are_trackable() {
        let audit = |sql, mutates| fail_closed_rows_are_trackable(ProxyMode::Audit, sql, mutates);
        assert!(audit("  select 1", false));
        assert!(!audit("SELECT set_config('a', 'b', false)", true));
        for sql in ["", "SEL", "UPDATE t SET a = 1 RETURNING id", "WITH x AS (DELETE FROM t) SELECT 1"] {
            assert!(!audit(sql, false), "{sql}");
        }
    }
}
