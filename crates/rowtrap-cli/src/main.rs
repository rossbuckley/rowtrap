mod baseline;
mod baseline_git;
mod report;
mod upstream;
#[cfg(test)]
mod wire_tests;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use rowtrap_ast::{StatementAnalysis, analyze_sql};
use rowtrap_engine::{
    DEFAULT_MICRO_BUFFER_TTL, EngineConfig, IsolationPolicy, PoolIndex, ProxyMode, SafetyLog, SafetyPolicy,
    Telemetry, handle_client_connection,
};
use rowtrap_license::{ENV_LICENSE_KEY, FEATURE_CI_GATE, OLD_ENV_LICENSE_KEY, LicenseStatus, resolve_license};
use rowtrap_wire::{
    KeyFamily, UpstreamTlsConfig, UpstreamTlsMode, build_frontend_tls_acceptor, ephemeral_frontend_tls_acceptor,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::baseline::{Baseline, BaselineReport};
use crate::baseline_git::{BaselineFile, PullRequest};
use crate::upstream::DEFAULT_UPSTREAM;
use crate::report::{
    AuditReport, CiGateReport, CiPolicy, CostAssumptions, TAP_BYPASSED_HELP, counted, loop_line, loops_note,
    new_table_note, render_audit_html, render_ci_junit, render_ci_markdown,
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Exit code for license verification failures (forged / tampered / expired / missing key).
const EXIT_LICENSE_ERROR: u8 = 3;
/// Exit code for internal / startup errors of `rowtrap ci-gate` itself.
const EXIT_INTERNAL_ERROR: u8 = 4;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliIsolationMode {
    Burst,
    #[value(name = "tx-only")]
    TxOnly,
}

impl From<CliIsolationMode> for IsolationPolicy {
    fn from(v: CliIsolationMode) -> Self {
        match v {
            CliIsolationMode::Burst => Self::Burst,
            CliIsolationMode::TxOnly => Self::TxOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliUpstreamTlsMode {
    Auto,
    Disable,
    Prefer,
    Require,
    #[value(name = "verify-ca")]
    VerifyCa,
    #[value(name = "verify-full")]
    VerifyFull,
}

/// Upstream connectivity & engine tuning flags shared by `proxy`, `audit` and `ci-gate`.
#[derive(Debug, Clone, Args)]
struct UpstreamArgs {
    /// PostgreSQL server to forward to, as host:port (IP or DNS hostname) [default:
    /// 127.0.0.1:5432. `ci-gate` first takes the server that DATABASE_URL names, then PGHOST and
    /// PGPORT, and stops if they don't name exactly one]
    #[arg(long)]
    upstream: Option<String>,

    /// Cross-connection MVCC isolation policy (`burst` or `tx-only`)
    #[arg(long, value_enum, default_value_t = CliIsolationMode::Burst)]
    isolation: CliIsolationMode,

    /// Idle gap in milliseconds after which a query burst is considered over (active under
    /// `--isolation burst`) [default: 15 for `proxy` and `audit`, 500 for `ci-gate`
    /// and for loops that `audit` follows across connections]
    #[arg(long)]
    burst_gap_ms: Option<u64>,

    /// Simulated upstream network round-trip latency in milliseconds
    #[arg(long, default_value_t = 0)]
    sim_rtt_ms: u64,

    /// Largest bound `LIMIT $N` value inlined as a literal into specialized backend batch
    /// statements (guards against generic-plan choices made without the LIMIT value; 0 disables)
    #[arg(long, default_value_t = rowtrap_ast::MAX_INLINE_LIMIT, value_parser = clap::value_parser!(i64).range(0..=rowtrap_ast::MAX_INLINE_LIMIT))]
    inline_limit_max: i64,

    /// TLS to PostgreSQL. `auto` uses it if the client does and the server offers it; `ci-gate` also
    /// goes by the sslmode in DATABASE_URL or PGSSLMODE [default: auto for `ci-gate` and `audit`,
    /// disable for `proxy`]
    #[arg(long, value_enum)]
    upstream_tls: Option<CliUpstreamTlsMode>,

    /// Custom PEM CA bundle for upstream PostgreSQL TLS verification
    #[arg(long)]
    upstream_ca: Option<PathBuf>,

    /// Optional TLS SNI / hostname override for upstream verification (defaults to the upstream's host)
    #[arg(long)]
    upstream_sni: Option<String>,
}

/// The certificate that clients see.
#[derive(Debug, Clone, Args)]
struct CertificateArgs {
    /// PEM certificate chain for clients that connect with TLS. Without it, `ci-gate` and `audit` use
    /// a self-signed one that they make in memory, and `proxy` offers no TLS
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,

    /// PEM private key of --tls-cert
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
struct CommonServerArgs {
    /// Listen address for incoming PostgreSQL clients
    #[arg(long, default_value = "127.0.0.1:6432")]
    listen: SocketAddr,

    #[command(flatten)]
    upstream: UpstreamArgs,

    #[command(flatten)]
    certificate: CertificateArgs,

    /// HTTP endpoint listen address (/metrics, /healthz, /readyz, /control/*)
    #[arg(long, default_value = "127.0.0.1:9432")]
    metrics_listen: SocketAddr,

    /// Graceful drain timeout on SIGINT/SIGTERM: wait this long for in-flight queries to reach
    /// a ReadyForQuery boundary before exiting
    #[arg(long, default_value_t = 5000)]
    drain_timeout_ms: u64,

    /// Bearer token required for POST /control/* (unset = no auth; bind metrics to a private interface)
    #[arg(long, env = "ROWTRAP_CONTROL_TOKEN", hide_env_values = true)]
    control_token: Option<String>,
}

/// Savings-model inputs and license flags for report exports.
#[derive(Debug, Clone, Args)]
struct ReportArgs {
    /// Write a self-contained (zero-CDN, print-ready) HTML report on exit
    #[arg(long)]
    html_out: Option<PathBuf>,

    /// Show literal values in reported SQL. By default strings become '?' and numbers ?, so
    /// reports and CI logs carry no data. For local debugging only
    #[arg(long, default_value_t = false)]
    show_sql_literals: bool,

    /// Write the machine-readable JSON report on exit
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Round-trip time (ms) used to project latency saved
    #[arg(long, default_value_t = 2.0)]
    est_rtt_ms: f64,

    /// Sustained production QPS to project monthly savings against (default: observed QPS)
    #[arg(long)]
    production_qps: Option<f64>,

    /// Aurora storage I/Os billed per eliminated query
    #[arg(long, default_value_t = 1.0)]
    aurora_io_per_query: f64,

    /// Aurora I/O price in USD per 1M requests
    #[arg(long, default_value_t = 0.20)]
    aurora_io_usd_per_million: f64,

    /// Aurora Serverless v2 ACU-seconds consumed per eliminated query
    #[arg(long, default_value_t = 0.0005)]
    aurora_acu_seconds_per_query: f64,

    /// Aurora Serverless v2 USD per ACU-hour
    #[arg(long, default_value_t = 0.12)]
    aurora_acu_hour_usd: f64,

    /// Rowtrap license key (else ROWTRAP_LICENSE_KEY); omit for community/evaluation mode
    #[arg(long, hide_env_values = true)]
    license_key: Option<String>,

    /// Fail unless a valid license key is supplied (ci-gate also requires
    /// one automatically on private GitHub repositories; local runs and
    /// public repositories are free)
    #[arg(long, default_value_t = false)]
    require_license: bool,
}

impl ReportArgs {
    fn assumptions(&self) -> CostAssumptions {
        CostAssumptions {
            est_rtt_ms: self.est_rtt_ms.max(0.0),
            aurora_io_per_query: self.aurora_io_per_query.max(0.0),
            aurora_io_usd_per_million: self.aurora_io_usd_per_million.max(0.0),
            aurora_acu_seconds_per_query: self.aurora_acu_seconds_per_query.max(0.0),
            aurora_acu_hour_usd: self.aurora_acu_hour_usd.max(0.0),
            production_qps: self.production_qps,
        }
    }

    fn wants_export(&self) -> bool {
        self.html_out.is_some() || self.json_out.is_some()
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "rowtrap",
    version,
    about = "Rowtrap: speculative readahead & N+1 waterfall collapsing PostgreSQL (pgwire v3) proxy"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run active speculative readahead & N+1 collapsing proxy
    Proxy {
        #[command(flatten)]
        server: CommonServerArgs,

        /// Stateless backend mode for transaction poolers (PgBouncer < 1.21, RDS Proxy):
        /// zero named backend prepared statements, unnamed Parse/Bind/Execute per batch
        #[arg(long, default_value_t = false)]
        pgbouncer_compat: bool,
    },

    /// Run passive zero-rewrite wire tap audit mode and emit N+1 ROI receipts / reports
    Audit {
        #[command(flatten)]
        server: CommonServerArgs,

        /// Periodic terminal ROI summary window in seconds
        #[arg(long, default_value_t = 60)]
        window: u64,

        #[command(flatten)]
        report: ReportArgs,
    },

    /// Run a test command behind a passive Rowtrap audit tap and fail CI on N+1 regressions
    #[command(name = "ci-gate")]
    CiGate(Box<CiGateArgs>),

    /// Inspect AST Purity Gate classification and emit the exact CROSS JOIN LATERAL batch SQL
    Rewrite {
        /// Input SQL SELECT query to analyze and rewrite
        #[arg(long)]
        sql: String,

        /// Comma-separated sample keys for inline ARRAY[...] rendering (omit for parameterized $1::<type>[])
        #[arg(long)]
        keys: Option<String>,

        /// Key type family (`int`, `uuid`, or `text`)
        #[arg(long, default_value = "int")]
        family: String,

        /// Target candidate equality slot index
        #[arg(long, default_value_t = 0)]
        slot: usize,
    },

    /// Show offline license status (community / pro / enterprise)
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },
}

#[derive(Debug, Subcommand)]
enum LicenseAction {
    /// Verify the supplied (or ROWTRAP_LICENSE_KEY) key offline and print the tier
    Status {
        #[arg(long, hide_env_values = true)]
        license_key: Option<String>,
        #[arg(long, default_value_t = false)]
        require_license: bool,
    },
}

#[derive(Debug, Clone, Args)]
struct CiGateArgs {
    /// Listen address for the audit tap (port 0 = ephemeral; injected as ROWTRAP_PORT/ROWTRAP_ADDR)
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,

    #[command(flatten)]
    upstream: UpstreamArgs,

    #[command(flatten)]
    certificate: CertificateArgs,

    /// HTTP metrics endpoint for the audit tap (port 0 = ephemeral)
    #[arg(long, default_value = "127.0.0.1:0")]
    metrics_listen: SocketAddr,

    /// Maximum number of distinct N+1 waterfall chains allowed
    #[arg(long, default_value_t = 0)]
    max_n1_chains: u64,

    /// Maximum total eliminable (redundant) queries allowed (unset = unlimited)
    #[arg(long)]
    max_eliminated_queries: Option<u64>,

    /// Maximum per-chain amplification (child queries per batched query) allowed (unset = unlimited)
    #[arg(long)]
    max_amplification: Option<f64>,

    /// Pass even if the test command sent no queries through the tap (default: exit 4, because
    /// a run that bypassed the tap checked nothing)
    #[arg(long, default_value_t = false)]
    allow_zero_queries: bool,

    /// Fail if a SELECT without LIMIT or FETCH FIRST returns at least this many rows (0 disables)
    #[arg(long, default_value_t = 1000)]
    max_unbounded_rows: u64,

    /// Fail on migration statements that take dangerous locks: CREATE/DROP INDEX, REINDEX and DETACH
    /// PARTITION without CONCURRENTLY, FOREIGN KEY/CHECK without NOT VALID, UNIQUE/PRIMARY KEY
    /// without USING INDEX, ALTER COLUMN ... TYPE, SET NOT NULL, ADD COLUMN with REFERENCES or a
    /// volatile DEFAULT, VACUUM FULL
    #[arg(long, default_value_t = false)]
    block_unsafe_ddl: bool,

    /// Also fail on DDL that waits for a SHARE or stronger lock on an existing table while no
    /// lock_timeout is set
    #[arg(long, default_value_t = false, requires = "block_unsafe_ddl")]
    require_lock_timeout: bool,

    /// Exit 4 if the migration check only saw tables created in the same run, which are exempt. By
    /// default it warns and passes. A change that only adds new tables looks the same
    #[arg(long, default_value_t = false, requires = "block_unsafe_ddl")]
    fail_on_all_exempt_ddl: bool,

    /// Fail if more queries than this repeat with different values without an earlier result that
    /// the values came from. By default they are only listed, because a test that loads several
    /// records one by one looks the same
    #[arg(long, value_name = "N")]
    max_possible_loops: Option<u64>,

    /// Ignore the N+1 chains and unbounded SELECTs listed in this file, and fail on every other one.
    /// Migration locks are never ignored
    #[arg(long, value_name = "PATH", conflicts_with = "write_baseline")]
    baseline: Option<PathBuf>,

    /// Record this run's N+1 chains and unbounded SELECTs in a baseline file and pass, if the tests
    /// passed. Replaces the file, so run the whole suite
    #[arg(long, value_name = "PATH")]
    write_baseline: Option<PathBuf>,

    /// Write GitHub-flavored Markdown report (e.g. for $GITHUB_STEP_SUMMARY)
    #[arg(long, alias = "md-out")]
    markdown_out: Option<PathBuf>,

    /// Write JUnit XML report
    #[arg(long)]
    junit_out: Option<PathBuf>,

    #[command(flatten)]
    report: ReportArgs,

    /// Test command to run (after `--`)
    #[arg(last = true, required = true, num_args = 1..)]
    command: Vec<String>,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("rowtrap: failed to start async runtime: {e}");
            return ExitCode::from(EXIT_INTERNAL_ERROR);
        }
    };
    runtime.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> ExitCode {
    match cli.command {
        Commands::Proxy {
            server,
            pgbouncer_compat,
        } => exit_from(run_long_lived(ProxyMode::Proxy, server, pgbouncer_compat, None, None).await),
        Commands::Audit {
            server,
            window,
            report,
        } => {
            // Licensing never gates the core audit; it is only consulted for report exports
            // (and only rejects keys that were actually supplied, or with --require-license).
            let license = if report.wants_export() {
                match resolve_license(report.license_key.as_deref(), report.require_license) {
                    Ok(l) => Some(l),
                    Err(e) => {
                        eprintln!("rowtrap: license error: {e}");
                        return ExitCode::from(EXIT_LICENSE_ERROR);
                    }
                }
            } else {
                None
            };
            exit_from(
                run_long_lived(
                    ProxyMode::Audit,
                    server,
                    false,
                    Some(Duration::from_secs(window.max(1))),
                    license.map(|l| (report, l)),
                )
                .await,
            )
        }
        Commands::CiGate(args) => run_ci_gate(*args).await,
        Commands::Rewrite {
            sql,
            keys,
            family,
            slot,
        } => run_rewrite(&sql, keys, &family, slot),
        Commands::License { action } => match action {
            LicenseAction::Status {
                license_key,
                require_license,
            } => match resolve_license(license_key.as_deref(), require_license) {
                Ok(status) => {
                    println!("Rowtrap license: {status}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Rowtrap license: REJECTED: {e}");
                    ExitCode::from(EXIT_LICENSE_ERROR)
                }
            },
        },
    }
}

fn exit_from(res: Result<(), BoxError>) -> ExitCode {
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::from(1)
        }
    }
}

fn run_rewrite(sql: &str, keys: Option<String>, family: &str, slot: usize) -> ExitCode {
    let key_family = match family.to_ascii_lowercase().as_str() {
        "int" | "int2" | "int4" | "int8" | "bigint" | "integer" => KeyFamily::Int,
        "uuid" => KeyFamily::Uuid,
        "text" | "varchar" => KeyFamily::Text,
        other => {
            eprintln!("Unsupported key family '{other}'; expected int, uuid, or text");
            return ExitCode::from(2);
        }
    };
    match analyze_sql(sql) {
        StatementAnalysis::Eligible(analyzed) => {
            let out_sql = if let Some(k_csv) = keys {
                let parsed_keys: Vec<String> = k_csv
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                analyzed.rewrite_inline_array_lateral(slot, key_family, &parsed_keys)
            } else {
                analyzed.rewrite_parameterized_lateral(slot, key_family)
            };
            match out_sql {
                Some(s) => {
                    println!("{s}");
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("failed to rewrite query into a CROSS JOIN LATERAL batch");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("Query rejected by Rowtrap Fail-Closed Purity Gate: {other:?}");
            ExitCode::from(1)
        }
    }
}

// -------------------------------------------------------------------------------------------
// Server lifecycle
// -------------------------------------------------------------------------------------------

/// Burst gap on one connection for `proxy`, where it bounds how stale a buffered row can be, and for
/// `audit`, which projects what the proxy would save there.
const DEFAULT_BURST_GAP_MS: u64 = 15;
/// Burst gap for `ci-gate`, and between the connections of a pool for `audit`. The gate never serves buffered rows, so staleness is not a concern;
/// the gap only has to outlast the per-row work of a slow test.
const CI_GATE_BURST_GAP_MS: u64 = 500;
/// `ci-gate` lets the burst gap be the only time limit on a chain.
const CI_GATE_MICRO_BUFFER_TTL: Duration = Duration::from_secs(60);

fn burst_gap_ms(args: &UpstreamArgs, mode_default: u64) -> u64 {
    args.burst_gap_ms.unwrap_or(mode_default)
}

/// How far apart two queries of one N+1 may be if they run on different connections. `0` turns the
/// burst gap off for a single connection, but unrelated connections must never match without a limit.
fn pool_window(burst_gap_ms: u64) -> Duration {
    Duration::from_millis(if burst_gap_ms == 0 { CI_GATE_BURST_GAP_MS } else { burst_gap_ms })
}

/// `audit` follows N+1s across connections with the same index and limits as `ci-gate`. The proxy
/// never does: it serves buffered rows, and only to the connection they were read on.
fn audit_pool(mode: ProxyMode, upstream: &UpstreamArgs) -> Option<Arc<PoolIndex>> {
    (mode == ProxyMode::Audit).then(|| PoolIndex::new(pool_window(burst_gap_ms(upstream, CI_GATE_BURST_GAP_MS))))
}

struct ServerSettings {
    listen: SocketAddr,
    metrics_listen: SocketAddr,
    upstream: UpstreamArgs,
    /// The `host:port` to forward to, as named by the user.
    upstream_label: String,
    upstream_addr: SocketAddr,
    burst_gap_ms: u64,
    micro_buffer_ttl: Duration,
    safety: Option<Arc<SafetyLog>>,
    /// Correlates the connections of a pool (`ci-gate` and `audit`).
    pool: Option<Arc<PoolIndex>>,
    /// Record reported SQL without literal values.
    redact_literals: bool,
    /// Serve metrics only: nothing over HTTP may change what the gate records.
    read_only_http: bool,
    certificate: CertificateArgs,
    tls: TlsPlan,
    pgbouncer_compat: bool,
    control_token: Option<String>,
}

struct RunningServer {
    listen_addr: SocketAddr,
    metrics_addr: SocketAddr,
    telemetry: Arc<Telemetry>,
    started_at: Instant,
    stop_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

fn extract_host_from_endpoint(endpoint: &str) -> String {
    if let Some(rest) = endpoint.strip_prefix('[') {
        if let Some((ipv6, _)) = rest.split_once(']') {
            return ipv6.to_owned();
        }
    }
    endpoint
        .rsplit_once(':')
        .map(|(h, _)| h.to_owned())
        .unwrap_or_else(|| endpoint.to_owned())
}

async fn start_server(mode: ProxyMode, s: ServerSettings) -> Result<RunningServer, BoxError> {
    let sni_host = s
        .upstream
        .upstream_sni
        .clone()
        .unwrap_or_else(|| extract_host_from_endpoint(&s.upstream_label));
    let mut upstream_tls = UpstreamTlsConfig::build(s.tls.upstream, sni_host, s.upstream.upstream_ca.as_deref())?;
    upstream_tls.plaintext_retry = s.tls.plaintext_retry;

    let frontend_tls = match (&s.certificate.tls_cert, &s.certificate.tls_key) {
        (Some(cert), Some(key)) => Some(build_frontend_tls_acceptor(cert, key)?),
        _ if s.tls.offered => Some(ephemeral_frontend_tls_acceptor()?),
        _ => None,
    };

    let listener = TcpListener::bind(s.listen).await?;
    let metrics_listener = TcpListener::bind(s.metrics_listen).await?;
    let listen_addr = listener.local_addr()?;
    let metrics_addr = metrics_listener.local_addr()?;
    let telemetry = Arc::new(if s.redact_literals {
        Telemetry::redacted(mode)
    } else {
        Telemetry::new(mode)
    });
    let started_at = Instant::now();

    let isolation: IsolationPolicy = s.upstream.isolation.into();
    let config = EngineConfig {
        upstream_addr: s.upstream_addr,
        mode,
        isolation,
        burst_gap: Duration::from_millis(s.burst_gap_ms),
        micro_buffer_ttl: s.micro_buffer_ttl,
        sim_rtt: Duration::from_millis(s.upstream.sim_rtt_ms),
        upstream_tls,
        frontend_tls: frontend_tls.clone(),
        pgbouncer_compat: s.pgbouncer_compat,
        inline_limit_max: s.upstream.inline_limit_max,
        safety: s.safety,
        pool: s.pool,
    };

    info!(
        "Rowtrap {:?} listening on {} (frontend_tls={}) -> upstream {} [{}] (upstream_tls={:?}, isolation={:?}, burst_gap_ms={}, sim_rtt_ms={}, pgbouncer_compat={}, http=http://{}/metrics)",
        mode,
        listen_addr,
        frontend_tls.is_some(),
        s.upstream_label,
        s.upstream_addr,
        s.tls.upstream,
        isolation,
        s.burst_gap_ms,
        s.upstream.sim_rtt_ms,
        s.pgbouncer_compat,
        metrics_addr
    );

    let http_state = Arc::new(HttpState {
        telemetry: telemetry.clone(),
        started_at,
        control_token: first_token(s.control_token, std::env::var("STRIDE_CONTROL_TOKEN").ok()),
        read_only: s.read_only_http,
    });
    tokio::spawn(async move {
        loop {
            match metrics_listener.accept().await {
                Ok((stream, _)) => {
                    let st = http_state.clone();
                    tokio::spawn(async move {
                        let _ = serve_http(stream, st).await;
                    });
                }
                Err(e) => {
                    error!("metrics accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let accept_telemetry = telemetry.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((client, peer)) => {
                            let cfg = config.clone();
                            let tel = accept_telemetry.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_client_connection(client, cfg, tel).await {
                                    tracing::debug!("session {peer} ended: {e}");
                                }
                            });
                        }
                        Err(e) => {
                            error!("accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }
        // `listener` is dropped here: new connections are refused from this point on.
    });

    Ok(RunningServer {
        listen_addr,
        metrics_addr,
        telemetry,
        started_at,
        stop_tx,
        accept_task,
    })
}

impl RunningServer {
    /// Stops accepting, marks /readyz 503, and waits up to `timeout` for in-flight turns to
    /// reach a ReadyForQuery boundary. Returns the number of turns still in flight.
    async fn drain(self, timeout: Duration) -> u64 {
        self.telemetry.control.begin_drain();
        let _ = self.stop_tx.send(true);
        let _ = self.accept_task.await;
        let deadline = Instant::now() + timeout;
        loop {
            let inflight = self.telemetry.control.inflight_turns();
            if inflight == 0 || Instant::now() >= deadline {
                return inflight;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

async fn run_long_lived(
    mode: ProxyMode,
    args: CommonServerArgs,
    pgbouncer_compat: bool,
    audit_window: Option<Duration>,
    report: Option<(ReportArgs, LicenseStatus)>,
) -> Result<(), BoxError> {
    let drain_timeout = Duration::from_millis(args.drain_timeout_ms);
    let upstream_label = args.upstream.upstream.clone().unwrap_or_else(|| DEFAULT_UPSTREAM.to_owned());
    let upstream_addr = lookup_host(&upstream_label)
        .await?
        .next()
        .ok_or_else(|| format!("could not resolve upstream address '{upstream_label}'"))?;
    let tls = TlsPlan::new(mode, args.upstream.upstream_tls, None, upstream_addr.ip().is_loopback());
    let server = start_server(
        mode,
        ServerSettings {
            listen: args.listen,
            metrics_listen: args.metrics_listen,
            burst_gap_ms: burst_gap_ms(&args.upstream, DEFAULT_BURST_GAP_MS),
            micro_buffer_ttl: DEFAULT_MICRO_BUFFER_TTL,
            safety: None,
            pool: audit_pool(mode, &args.upstream),
            // Only `audit` passes report settings; the active proxy's own output is unchanged.
            redact_literals: report.as_ref().is_some_and(|(r, _)| !r.show_sql_literals),
            read_only_http: false,
            upstream: args.upstream,
            upstream_label: upstream_label.clone(),
            upstream_addr,
            certificate: args.certificate,
            tls,
            pgbouncer_compat,
            control_token: args.control_token,
        },
    )
    .await?;
    let telemetry = server.telemetry.clone();
    let started_at = server.started_at;

    spawn_sigusr1_toggle(telemetry.clone());

    if let Some(win) = audit_window {
        let periodic_telemetry = telemetry.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(win);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let snap = periodic_telemetry.snapshot();
                if snap.frontend_queries_total > 0 {
                    println!(
                        "{}",
                        periodic_telemetry.format_roi_receipt(started_at.elapsed().as_secs_f64())
                    );
                }
            }
        });
    }

    wait_for_shutdown_signal().await;
    info!(
        "Rowtrap received shutdown signal: draining (timeout {} ms, {} in-flight turn(s))...",
        drain_timeout.as_millis(),
        telemetry.control.inflight_turns()
    );
    let t_drain = Instant::now();
    let remaining = server.drain(drain_timeout).await;
    if remaining == 0 {
        info!(
            "Rowtrap drain complete in {} ms: all in-flight queries reached ReadyForQuery",
            t_drain.elapsed().as_millis()
        );
    } else {
        warn!(
            "Rowtrap drain timeout after {} ms with {remaining} turn(s) still in flight",
            t_drain.elapsed().as_millis()
        );
    }

    let elapsed = started_at.elapsed().as_secs_f64();
    println!("{}", telemetry.format_roi_receipt(elapsed));

    if let Some((rargs, license)) = report {
        let audit = AuditReport::build(
            &telemetry.snapshot(),
            elapsed,
            &upstream_label,
            &license,
            &rargs.assumptions(),
        );
        write_audit_outputs(&audit, None, &rargs)?;
    }
    Ok(())
}

fn write_audit_outputs(
    audit: &AuditReport,
    ci: Option<&CiGateReport>,
    rargs: &ReportArgs,
) -> Result<(), BoxError> {
    if let Some(path) = &rargs.html_out {
        write_file(path, &render_audit_html(audit, ci))?;
        info!("wrote HTML report to {}", path.display());
    }
    if let Some(path) = &rargs.json_out {
        let json = match ci {
            Some(r) => serde_json::to_string_pretty(r)?,
            None => serde_json::to_string_pretty(audit)?,
        };
        write_file(path, &json)?;
        info!("wrote JSON report to {}", path.display());
    }
    Ok(())
}

fn write_file(path: &Path, contents: &str) -> Result<(), BoxError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, contents)?;
    Ok(())
}

fn spawn_sigusr1_toggle(telemetry: Arc<Telemetry>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::user_defined1()) {
            Ok(mut sig) => {
                tokio::spawn(async move {
                    while sig.recv().await.is_some() {
                        let now = telemetry.control.toggle_passthrough();
                        warn!("SIGUSR1: fail-open passthrough is now {}", if now { "ENABLED" } else { "disabled" });
                    }
                });
            }
            Err(e) => warn!("SIGUSR1 handler unavailable: {e}"),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = telemetry;
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = sigterm.recv() => {},
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

// -------------------------------------------------------------------------------------------
// HTTP: /metrics, /healthz, /readyz, /control/*
// -------------------------------------------------------------------------------------------

struct HttpState {
    telemetry: Arc<Telemetry>,
    started_at: Instant,
    control_token: Option<String>,
    read_only: bool,
}

struct HttpResponse {
    status: &'static str,
    content_type: &'static str,
    body: String,
}

impl HttpResponse {
    fn json(status: &'static str, body: String) -> Self {
        Self {
            status,
            content_type: "application/json",
            body,
        }
    }
}

fn parse_bool_param(query: &str, key: &str) -> Option<bool> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k != key {
            return None;
        }
        match v.to_ascii_lowercase().as_str() {
            "true" | "1" | "on" | "yes" => Some(true),
            "false" | "0" | "off" | "no" => Some(false),
            _ => None,
        }
    })
}

fn route_http(method: &str, target: &str, auth_ok: bool, st: &HttpState) -> HttpResponse {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let changes_state = method != "GET" || path == "/metrics/reset";
    if st.read_only && changes_state {
        return HttpResponse::json(
            "403 Forbidden",
            r#"{"error":"read-only: ci-gate cannot be reset or switched off while tests run"}"#
                .to_owned(),
        );
    }
    let tel = &st.telemetry;
    let control = &tel.control;
    match (method, path) {
        (_, "/metrics/reset") => {
            tel.reset();
            HttpResponse::json(
                "200 OK",
                serde_json::to_string_pretty(&tel.snapshot()).unwrap_or_default(),
            )
        }
        ("GET", "/receipt") => HttpResponse {
            status: "200 OK",
            content_type: "text/plain; charset=utf-8",
            body: tel.format_roi_receipt(st.started_at.elapsed().as_secs_f64()),
        },
        ("GET", "/metrics") | ("GET", "/") => HttpResponse::json(
            "200 OK",
            serde_json::to_string_pretty(&tel.snapshot()).unwrap_or_default(),
        ),
        ("GET", "/healthz") => HttpResponse::json(
            "200 OK",
            serde_json::json!({
                "status": "ok",
                "passthrough": control.passthrough(),
                "draining": control.draining(),
                "active_connections": tel.active_connections.load(std::sync::atomic::Ordering::Relaxed),
                "uptime_secs": st.started_at.elapsed().as_secs_f64(),
            })
            .to_string(),
        ),
        ("GET", "/readyz") => {
            if control.draining() {
                HttpResponse::json(
                    "503 Service Unavailable",
                    r#"{"ready":false,"reason":"draining"}"#.to_owned(),
                )
            } else {
                HttpResponse::json(
                    "200 OK",
                    serde_json::json!({"ready": true, "passthrough": control.passthrough()})
                        .to_string(),
                )
            }
        }
        ("GET", "/control/passthrough") => HttpResponse::json(
            "200 OK",
            serde_json::json!({"passthrough": control.passthrough()}).to_string(),
        ),
        ("POST", "/control/passthrough") => {
            if !auth_ok {
                return HttpResponse::json(
                    "401 Unauthorized",
                    r#"{"error":"missing or invalid bearer token"}"#.to_owned(),
                );
            }
            match parse_bool_param(query, "enabled") {
                Some(enabled) => {
                    let previous = control.set_passthrough(enabled);
                    if previous != enabled {
                        warn!(
                            "HTTP control: fail-open passthrough is now {}",
                            if enabled { "ENABLED" } else { "disabled" }
                        );
                    }
                    HttpResponse::json(
                        "200 OK",
                        serde_json::json!({"passthrough": enabled, "previous": previous})
                            .to_string(),
                    )
                }
                None => HttpResponse::json(
                    "400 Bad Request",
                    r#"{"error":"expected ?enabled=true|false"}"#.to_owned(),
                ),
            }
        }
        ("GET", "/control/quarantine") => HttpResponse::json(
            "200 OK",
            serde_json::json!({
                "quarantined_templates_total": control.quarantined_templates_total(),
                "templates": control.quarantined_templates().iter().map(|h| format!("{h:016x}")).collect::<Vec<_>>(),
            })
            .to_string(),
        ),
        ("POST", "/control/quarantine/reset") => {
            if !auth_ok {
                return HttpResponse::json(
                    "401 Unauthorized",
                    r#"{"error":"missing or invalid bearer token"}"#.to_owned(),
                );
            }
            let cleared = control.clear_quarantine();
            HttpResponse::json("200 OK", serde_json::json!({"cleared": cleared}).to_string())
        }
        _ => HttpResponse::json("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
    }
}

async fn serve_http(mut stream: TcpStream, st: Arc<HttpState>) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    // Read until end of headers (or 16 KiB / 2s, whichever first).
    let read_headers = async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    if tokio::time::timeout(Duration::from_secs(2), read_headers)
        .await
        .is_err()
        || buf.is_empty()
    {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf);
    let mut lines = req.lines();
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let target = parts.next().unwrap_or("/metrics").to_owned();

    let auth_ok = match &st.control_token {
        None => true,
        Some(token) => lines.any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("authorization")
                    && v.trim().strip_prefix("Bearer ").map(str::trim) == Some(token.as_str())
            })
        }),
    };

    let resp = route_http(&method, &target, auth_ok, &st);
    let out = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp.status,
        resp.content_type,
        resp.body.len(),
        resp.body
    );
    stream.write_all(out.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// The variable was called `STRIDE_CONTROL_TOKEN` before v1.4.0. Ignoring the old one, also when the
/// new one is set but empty, would leave the endpoint open.
fn first_token(token: Option<String>, old: Option<String>) -> Option<String> {
    token.filter(|t| !t.is_empty()).or(old).filter(|t| !t.is_empty())
}

// -------------------------------------------------------------------------------------------
// rowtrap ci-gate
// -------------------------------------------------------------------------------------------

/// Rewrites the host/port of a PostgreSQL connection string (URL or `key=value` form) to point
/// at the Rowtrap audit tap, preserving credentials, database, and parameters. Only the parameters
/// that name a server are dropped: clients prefer them to the address, and would bypass the tap.
fn rewrite_database_url(url: &str, host: &str, port: u16) -> String {
    let trimmed = url.trim();
    if let Some(scheme_end) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_end + 3];
        let rest = &trimmed[scheme_end + 3..];
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let userinfo = authority
            .rfind('@')
            .map(|at| &authority[..=at])
            .unwrap_or("");
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
        let names_server = |pair: &str| matches!(pair.split('=').next(), Some("host" | "hostaddr" | "port"));
        if !query.split('&').any(names_server) {
            return format!("{scheme}{userinfo}{host_fmt}:{port}{tail}");
        }
        let kept: Vec<&str> = query.split('&').filter(|pair| !names_server(pair)).collect();
        let mark = if kept.is_empty() { "" } else { "?" };
        return format!("{scheme}{userinfo}{host_fmt}:{port}{path}{mark}{}", kept.join("&"));
    }
    // libpq keyword/value form
    let mut out: Vec<String> = Vec::new();
    let mut saw_host = false;
    let mut saw_port = false;
    for kv in trimmed.split_whitespace() {
        match kv.split_once('=') {
            Some(("host" | "hostaddr", _)) => {
                if !saw_host {
                    out.push(format!("host={host}"));
                    saw_host = true;
                }
            }
            Some(("port", _)) => {
                out.push(format!("port={port}"));
                saw_port = true;
            }
            _ => out.push(kv.to_owned()),
        }
    }
    if !saw_host {
        out.push(format!("host={host}"));
    }
    if !saw_port {
        out.push(format!("port={port}"));
    }
    out.join(" ")
}

/// Paid gate policy: ci-gate is free for local runs and public repositories;
/// a licence key is required on private CI repositories. `--require-license`
/// forces it anywhere. On GitHub Actions the repository visibility is read
/// from the event payload (`repository.private`); the composite action also
/// passes `--require-license` explicitly for private repos, so the gate
/// holds even if the payload shape changes. If visibility cannot be
/// determined, the gate does not auto-require (the action's explicit flag
/// is the backstop) — local and public use must never break.
fn github_repo_private_from_event(event_json: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(event_json).ok()?;
    v.get("repository")?.get("private")?.as_bool()
}

fn ci_license_required(
    explicit: bool,
    github_actions: Option<&str>,
    event_json: Option<&str>,
) -> bool {
    if explicit {
        return true;
    }
    if github_actions != Some("true") {
        return false;
    }
    event_json
        .and_then(github_repo_private_from_event)
        .unwrap_or(false)
}

fn effective_require_license(explicit: bool) -> bool {
    let github_actions = std::env::var("GITHUB_ACTIONS").ok();
    let event_json = std::env::var("GITHUB_EVENT_PATH")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok());
    ci_license_required(
        explicit,
        github_actions.as_deref(),
        event_json.as_deref(),
    )
}

/// When a licence is required, it must actually carry the ci_gate feature —
/// a valid key for some other feature does not unlock the gate.
fn license_satisfies_gate(status: &LicenseStatus, required: bool) -> bool {
    !required || status.has_feature(FEATURE_CI_GATE)
}

const CERTIFICATE_HELP: &str = "To see the queries, Rowtrap has to end the TLS connection with a certificate of its own, which no CA has signed. Clients that check certificates refuse it: with sslmode=verify-ca or verify-full, with a ~/.postgresql/root.crt, and node-postgres (also in Prisma 7) even with sslmode=require. Use sslmode=disable for this step: that connection stays on this machine, and with --upstream-tls=verify-full Rowtrap checks the server instead. With node-postgres, sslmode=no-verify works too. Or give Rowtrap a certificate that your tests trust, with --tls-cert and --tls-key.";
const NOT_OFFERED_HELP: &str = "With this --upstream-tls, Rowtrap only offers TLS to your tests if DATABASE_URL or PGSSLMODE says sslmode=require. Set that, or leave --upstream-tls out: Rowtrap then also encrypts its connections to the server, if the server offers TLS.";

/// libpq's `sslmode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SslMode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl SslMode {
    fn read(value: &str) -> Option<Self> {
        Some(match value.trim_matches('\'').to_ascii_lowercase().as_str() {
            "disable" | "false" => Self::Disable,
            "allow" => Self::Allow,
            "prefer" => Self::Prefer,
            // `no-verify` is node-postgres' name for libpq's `require`.
            "require" | "true" | "no-verify" => Self::Require,
            "verify-ca" => Self::VerifyCa,
            "verify-full" => Self::VerifyFull,
            _ => return None,
        })
    }
}

/// The TLS mode that the tests' settings ask for, and which one. Clients prefer the connection string.
fn requested_tls(database_url: &str, pgsslmode: &str) -> Option<(&'static str, SslMode)> {
    database_url
        .split(|c: char| matches!(c, '?' | '&') || c.is_whitespace())
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| matches!(k.to_ascii_lowercase().as_str(), "sslmode" | "ssl"))
        .find_map(|(_, v)| SslMode::read(v))
        .map(|mode| ("DATABASE_URL", mode))
        .or_else(|| SslMode::read(pgsslmode.trim()).map(|mode| ("PGSSLMODE", mode)))
}

/// Which connections to encrypt: the client's to Rowtrap, and Rowtrap's to PostgreSQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TlsPlan {
    upstream: UpstreamTlsMode,
    /// If TLS to PostgreSQL doesn't work, connect without it.
    plaintext_retry: bool,
    /// Offer TLS to clients, also without --tls-cert.
    offered: bool,
}

impl TlsPlan {
    fn new(mode: ProxyMode, flag: Option<CliUpstreamTlsMode>, wanted: Option<SslMode>, same_machine: bool) -> Self {
        use CliUpstreamTlsMode as Flag;
        let tap = mode == ProxyMode::Audit;
        let flag = flag.unwrap_or(if tap { Flag::Auto } else { Flag::Disable });
        // Encryption that the user asked for must not go away silently on a network.
        let insists = wanted.is_some_and(|w| w >= SslMode::Require);
        let upstream = match flag {
            Flag::Auto => match wanted {
                None | Some(SslMode::Allow) => UpstreamTlsMode::Mirror,
                Some(SslMode::Disable) => UpstreamTlsMode::Disable,
                Some(SslMode::Prefer | SslMode::Require) => UpstreamTlsMode::Prefer,
                Some(SslMode::VerifyCa) => UpstreamTlsMode::VerifyCa,
                Some(SslMode::VerifyFull) => UpstreamTlsMode::VerifyFull,
            },
            Flag::Disable => UpstreamTlsMode::Disable,
            Flag::Prefer => UpstreamTlsMode::Prefer,
            Flag::Require => UpstreamTlsMode::Require,
            Flag::VerifyCa => UpstreamTlsMode::VerifyCa,
            Flag::VerifyFull => UpstreamTlsMode::VerifyFull,
        };
        let verifies = matches!(upstream, UpstreamTlsMode::VerifyCa | UpstreamTlsMode::VerifyFull);
        Self {
            upstream,
            plaintext_retry: flag == Flag::Auto && !verifies && (same_machine || (tap && !insists)),
            // With TLS on both sides, clients that use SCRAM channel binding can't log in. libpq does if
            // it can, but it is as happy without TLS, unless it was told to insist.
            offered: tap && (matches!(flag, Flag::Auto | Flag::Disable) || insists),
        }
    }
}

async fn run_ci_gate(args: CiGateArgs) -> ExitCode {
    let require_license = effective_require_license(args.report.require_license);
    let license = match resolve_license(args.report.license_key.as_deref(), require_license) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("rowtrap ci-gate: license error: {e}");
            if require_license {
                eprintln!(
                    "rowtrap ci-gate: private repositories need a licence key \
                     (ROWTRAP_LICENSE_KEY); local runs and public repositories are free"
                );
            }
            return ExitCode::from(EXIT_LICENSE_ERROR);
        }
    };
    if !license_satisfies_gate(&license, require_license) {
        eprintln!(
            "rowtrap ci-gate: license error: supplied key does not include the \
             '{FEATURE_CI_GATE}' feature required on private repositories"
        );
        return ExitCode::from(EXIT_LICENSE_ERROR);
    }
    eprintln!("rowtrap ci-gate: license tier {}", license.summary());

    // Before the tests start: a broken baseline must never look like a pass, or like no baseline.
    let known = match args.baseline.as_deref().map(Baseline::load).transpose() {
        Ok(known) => known,
        Err(e) => {
            eprintln!("rowtrap ci-gate: baseline error: {e}");
            eprintln!("rowtrap ci-gate: create the file with --write-baseline and commit it");
            return ExitCode::from(EXIT_INTERNAL_ERROR);
        }
    };

    // Before the tests start, because they could change the file too.
    let baseline_file = if args.markdown_out.is_some() && args.write_baseline.is_none() {
        let folder = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        baseline_git::inspect(args.baseline.as_deref(), &folder, &PullRequest::from_env()).await
    } else {
        BaselineFile::None
    };

    // Before the tests start: they must never run against another server than the one they name.
    let explicit = args.upstream.upstream.as_deref();
    let settings = match upstream::Settings::from_env() {
        Err(e) if explicit.is_none() => Err(e),
        settings => Ok(settings.unwrap_or_default()),
    };
    let database_url = settings.as_ref().ok().and_then(|s| s.database_url.clone());
    let resolved = match settings.and_then(|s| upstream::resolve(explicit, &s)) {
        Ok(resolved) => resolved,
        Err(e) => {
            eprintln!("rowtrap ci-gate: upstream error: {e}");
            return ExitCode::from(EXIT_INTERNAL_ERROR);
        }
    };
    let upstream_label = resolved.address;
    eprintln!("rowtrap ci-gate: upstream {upstream_label} ({})", resolved.source);
    if let Some(note) = &resolved.note {
        eprintln!("rowtrap ci-gate: note: {note}");
    }
    let upstream_addr = match upstream::reachable(&upstream_label).await {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("rowtrap ci-gate: failed to start audit tap: {e}");
            return ExitCode::from(EXIT_INTERNAL_ERROR);
        }
    };
    let shown_command = upstream::redact_command(&args.command, database_url.as_deref());
    let burst_gap = burst_gap_ms(&args.upstream, CI_GATE_BURST_GAP_MS);
    let safety = SafetyLog::new(SafetyPolicy {
        max_unbounded_rows: args.max_unbounded_rows,
        block_unsafe_ddl: args.block_unsafe_ddl,
        require_lock_timeout: args.require_lock_timeout,
        find_loops: true,
        redact_literals: !args.report.show_sql_literals,
    });
    let wanted_tls = requested_tls(
        &std::env::var("DATABASE_URL").unwrap_or_default(),
        &std::env::var("PGSSLMODE").unwrap_or_default(),
    );
    let wanted_mode = wanted_tls.as_ref().map(|(_, mode)| *mode);
    let tls = TlsPlan::new(ProxyMode::Audit, args.upstream.upstream_tls, wanted_mode, upstream_addr.ip().is_loopback());
    let server = match start_server(
        ProxyMode::Audit,
        ServerSettings {
            listen: args.listen,
            metrics_listen: args.metrics_listen,
            upstream: args.upstream.clone(),
            upstream_label: upstream_label.clone(),
            upstream_addr,
            burst_gap_ms: burst_gap,
            micro_buffer_ttl: CI_GATE_MICRO_BUFFER_TTL,
            safety: Some(safety.clone()),
            pool: Some(PoolIndex::new(pool_window(burst_gap))),
            redact_literals: !args.report.show_sql_literals,
            read_only_http: true,
            certificate: args.certificate.clone(),
            tls,
            pgbouncer_compat: false,
            control_token: None,
        },
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rowtrap ci-gate: failed to start audit tap: {e}");
            return ExitCode::from(EXIT_INTERNAL_ERROR);
        }
    };

    let client_ip = match server.listen_addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    let host = client_ip.to_string();
    let port = server.listen_addr.port();
    let addr = SocketAddr::new(client_ip, port);
    eprintln!(
        "rowtrap ci-gate: passive N+1 audit tap on {addr} -> {upstream_label} (metrics http://{})",
        server.metrics_addr
    );

    let mut cmd = tokio::process::Command::new(&args.command[0]);
    cmd.args(&args.command[1..]);
    // Test commands written before v1.4.0 use the old prefix.
    for prefix in ["ROWTRAP", "STRIDE"] {
        cmd.env(format!("{prefix}_PORT"), port.to_string())
            .env(format!("{prefix}_HOST"), &host)
            .env(format!("{prefix}_ADDR"), addr.to_string())
            .env(format!("{prefix}_METRICS_URL"), format!("http://{}", server.metrics_addr));
    }
    // The licence key is for the gate, not the test suite: never leak
    // it into the child process environment (logs, snapshots, etc.).
    cmd.env_remove(ENV_LICENSE_KEY)
        .env_remove(OLD_ENV_LICENSE_KEY)
        .kill_on_drop(true);
    if let Some((setting, SslMode::VerifyCa | SslMode::VerifyFull)) = &wanted_tls
        && args.certificate.tls_cert.is_none()
    {
        eprintln!("rowtrap ci-gate: hint: {setting} makes your tests check the server's certificate. {CERTIFICATE_HELP}");
    }
    if let Ok(db_url) = std::env::var("DATABASE_URL") {
        if !db_url.trim().is_empty() {
            cmd.env("DATABASE_URL", rewrite_database_url(&db_url, &host, port));
        }
    }

    let started = Instant::now();
    let status = match cmd.status().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "rowtrap ci-gate: failed to run test command {shown_command:?}: {e}"
            );
            return ExitCode::from(EXIT_INTERNAL_ERROR);
        }
    };
    let test_exit_code = status.code();

    // Let sessions observe client EOF and finalize lineage windows before snapshotting.
    let settle_deadline = Instant::now() + Duration::from_secs(2);
    while server
        .telemetry
        .active_connections
        .load(std::sync::atomic::Ordering::Relaxed)
        > 0
        && Instant::now() < settle_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let snap = server.telemetry.snapshot();
    let mut audit = AuditReport::build(
        &snap,
        started.elapsed().as_secs_f64(),
        &upstream_label,
        &license,
        &args.report.assumptions(),
    );
    let mut findings = safety.findings();
    // Writing compares the run with its own findings, so all of them are known.
    let writing = args
        .write_baseline
        .as_ref()
        .map(|_| Baseline::from_findings(&audit, &findings));
    let suppressed = known.as_ref().or(writing.as_ref()).map(|b| {
        let complete = test_exit_code == Some(0) && audit.intercepted_queries > 0;
        b.suppress(&mut audit, &mut findings, args.max_unbounded_rows, complete)
    });
    let mut report = CiGateReport::evaluate(
        audit,
        CiPolicy {
            max_n1_chains: args.max_n1_chains,
            max_eliminated_queries: args.max_eliminated_queries,
            max_amplification: args.max_amplification,
            allow_zero_queries: args.allow_zero_queries,
            max_unbounded_rows: args.max_unbounded_rows,
            block_unsafe_ddl: args.block_unsafe_ddl,
            require_lock_timeout: args.require_lock_timeout,
            fail_on_all_exempt_ddl: args.fail_on_all_exempt_ddl,
            max_possible_loops: args.max_possible_loops,
        },
        shown_command,
        test_exit_code,
        addr.to_string(),
        findings,
    );
    report.baseline_file = baseline_file;
    let server_telemetry = server.telemetry.clone();
    let _ = server.drain(Duration::from_millis(500)).await;

    let mut write_err = None;
    if let (Some(path), Some(result)) = (args.baseline.as_ref().or(args.write_baseline.as_ref()), suppressed) {
        let mut written = false;
        // Migration locks fail the run but have no place in the file, so they don't stop it. Failed
        // tests, no queries or more findings than can be listed would make it incomplete.
        if let Some(new) = writing.filter(|_| {
            report.test_exit_code == Some(0) && !report.tap_bypassed && report.safety.unbounded_selects_total == 0
        }) {
            match new.to_json().map_err(BoxError::from).and_then(|json| write_file(path, &json)) {
                Ok(()) => written = true,
                Err(e) => write_err = Some(format!("{}: {e}", path.display())),
            }
        }
        report.baseline = Some(BaselineReport {
            path: path.display().to_string(),
            writing: args.write_baseline.is_some(),
            written,
            result,
        });
    }
    if let Some(path) = &args.markdown_out {
        if let Err(e) = write_file(path, &render_ci_markdown(&report)) {
            write_err = Some(format!("{}: {e}", path.display()));
        }
    }
    if let Some(path) = &args.junit_out {
        if let Err(e) = write_file(path, &render_ci_junit(&report)) {
            write_err = Some(format!("{}: {e}", path.display()));
        }
    }
    if let Err(e) = write_audit_outputs(&report.audit, Some(&report), &args.report) {
        write_err = Some(e.to_string());
    }
    if let Some(e) = write_err {
        eprintln!("rowtrap ci-gate: failed to write report: {e}");
        return ExitCode::from(EXIT_INTERNAL_ERROR);
    }

    let a = &report.audit;
    eprintln!(
        "rowtrap ci-gate: {} | {} queries -> {} projected ({} eliminable) | {} N+1 chain(s) | policy {}",
        report.verdict,
        a.intercepted_queries,
        a.projected_queries,
        a.queries_eliminated,
        a.chains.len(),
        if report.tap_bypassed {
            "NOT CHECKED"
        } else if report.policy_passed() {
            "passed"
        } else {
            "VIOLATED"
        }
    );
    if report.tap_bypassed {
        eprintln!("  - {TAP_BYPASSED_HELP}");
    }
    for warning in &report.warnings {
        eprintln!("\nrowtrap ci-gate: WARNING: {warning}\n");
    }
    let count = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    let failed = report.test_exit_code != Some(0) || report.tap_bypassed;
    let tls_abandoned = count(&server_telemetry.tls_abandoned);
    // Clients with sslmode=prefer go on without TLS, so this alone is no problem.
    if tls_abandoned > 0 && failed && !matches!(wanted_mode, Some(SslMode::VerifyCa | SslMode::VerifyFull)) {
        eprintln!("rowtrap ci-gate: hint: {tls_abandoned} connection(s) asked for TLS and hung up when they saw the certificate. {CERTIFICATE_HELP}");
    }
    let tls_refused = count(&server_telemetry.tls_refused_disconnects);
    if tls_refused > 0 {
        eprintln!("rowtrap ci-gate: hint: {tls_refused} connection(s) insisted on TLS and gave up. {NOT_OFFERED_HELP}");
    }
    if let Some((setting, SslMode::Require)) = &wanted_tls
        && count(&server_telemetry.upstream_tls_declined) > 0
    {
        eprintln!("rowtrap ci-gate: note: {setting} asks for TLS, but {upstream_label} doesn't offer it, so Rowtrap's connections to it were not encrypted. Without Rowtrap, your tests would refuse this server");
    }
    let plaintext_retries = count(&server_telemetry.upstream_plaintext_retries);
    if plaintext_retries > 0 {
        eprintln!("rowtrap ci-gate: note: {plaintext_retries} connection(s) to {upstream_label} went without TLS, because their logins can't pass through a tap with it (SCRAM channel binding, or a failed handshake). To encrypt them, add channel_binding=disable to the connection settings of your tests");
    }
    for notice in &report.truncation_notices {
        eprintln!("  - {notice}");
    }
    if let Some(b) = &report.baseline {
        eprintln!("  - baseline: {}", b.summary());
        if let Some(note) = b.stale_note() {
            eprintln!("  - baseline: {note}");
        }
        for line in b.stale_lines().iter().take(5) {
            eprintln!("    did not fire: {line}");
        }
    }
    for c in report.checks.iter().filter(|c| !c.passed) {
        eprintln!("  - {}", c.failure());
    }
    for c in report.new_chains().take(5) {
        eprintln!(
            "  - chain {}: {} ({} child queries, {:.1}x amplification)",
            c.rank, c.join_key, c.observed_child_queries, c.amplification
        );
    }
    for s in report.safety.unbounded_selects.iter().take(5) {
        let origin = s.origin.as_ref().map(|o| format!(" (called from {})", o.label()));
        eprintln!("  - unbounded SELECT: {} rows: {}{}", s.max_rows, s.sql, origin.unwrap_or_default());
    }
    if report.safety.ddl_on_new_tables > 0 && !report.all_ddl_exempt {
        eprintln!("  - migration check: {}", new_table_note(report.safety.ddl_on_new_tables));
    }
    for d in report.safety.unsafe_ddl.iter().take(5) {
        eprintln!("  - {}: {} ({})", d.rule.title(), d.sql, d.lock_risk);
    }
    let loops = &report.safety.possible_loops;
    if !loops.is_empty() {
        eprintln!("  - {}: {}", counted(report.safety.possible_loops_total, "possible loop"), loops_note(&report.policy, report.safety.possible_loops_total));
    }
    for l in loops.iter().take(5) {
        let origin = l.origin.as_ref().map(|o| format!(" (called from {})", o.label()));
        eprintln!("    {}: {}{}", loop_line(l), l.sql, origin.unwrap_or_default());
    }
    let waste = report.audit.waste_summary();
    if !waste.is_empty() {
        eprint!("\n{waste}");
    }
    ExitCode::from(u8::try_from(report.exit_code.clamp(0, 255)).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_control_token_does_not_hide_the_old_one() {
        let first = |new: Option<&str>, old: Option<&str>| first_token(new.map(str::to_owned), old.map(str::to_owned));
        assert_eq!(first(Some(""), Some("old")).as_deref(), Some("old"));
        assert_eq!(first(None, Some("old")).as_deref(), Some("old"));
        assert_eq!(first(Some("new"), Some("old")).as_deref(), Some("new"));
        assert_eq!(first(Some(""), Some("")), None);
    }

    #[test]
    fn md_out_is_the_same_flag_as_markdown_out() {
        for flag in ["--markdown-out", "--md-out"] {
            let Commands::CiGate(a) = Cli::try_parse_from(["rowtrap", "ci-gate", flag, "r.md", "--", "t"]).unwrap().command else {
                panic!("ci-gate");
            };
            assert_eq!(a.markdown_out, Some(PathBuf::from("r.md")), "{flag}");
        }
    }

    #[test]
    fn burst_gap_default_is_raised_for_ci_gate_only() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).unwrap().command;
        let gate = |args: &[&str]| match parse(args) {
            Commands::CiGate(a) => (
                burst_gap_ms(&a.upstream, CI_GATE_BURST_GAP_MS),
                a.allow_zero_queries,
            ),
            other => panic!("{other:?}"),
        };
        assert_eq!(gate(&["rowtrap", "ci-gate", "--", "true"]), (500, false));
        let Commands::CiGate(defaults) = parse(&["rowtrap", "ci-gate", "--", "true"]) else {
            panic!("ci-gate");
        };
        assert_eq!((defaults.max_unbounded_rows, defaults.block_unsafe_ddl), (1000, false));
        assert_eq!(
            gate(&["rowtrap", "ci-gate", "--burst-gap-ms", "40", "--allow-zero-queries", "--", "t"]),
            (40, true)
        );
        for mode in ["proxy", "audit"] {
            let (Commands::Proxy { server, .. } | Commands::Audit { server, .. }) =
                parse(&["rowtrap", mode])
            else {
                panic!("{mode}");
            };
            assert_eq!(burst_gap_ms(&server.upstream, DEFAULT_BURST_GAP_MS), 15, "{mode}");
            assert!(audit_pool(ProxyMode::Audit, &server.upstream).is_some());
            assert!(audit_pool(ProxyMode::Proxy, &server.upstream).is_none());
        }
        assert_eq!(DEFAULT_MICRO_BUFFER_TTL, Duration::from_millis(100));
    }

    #[test]
    fn pools_always_have_a_time_limit() {
        assert_eq!(pool_window(0), Duration::from_millis(500));
        assert_eq!(pool_window(2_000), Duration::from_secs(2));
    }

    #[test]
    fn gate_http_is_read_only() {
        let mut st = HttpState {
            telemetry: Arc::new(Telemetry::new(ProxyMode::Audit)),
            started_at: Instant::now(),
            control_token: None,
            read_only: true,
        };
        for (method, path) in [
            ("GET", "/metrics/reset"),
            ("POST", "/metrics/reset"),
            ("POST", "/control/passthrough?enabled=true"),
            ("POST", "/control/quarantine/reset"),
        ] {
            assert_eq!(route_http(method, path, true, &st).status, "403 Forbidden", "{path}");
        }
        assert!(!st.telemetry.control.passthrough());
        for path in ["/metrics", "/healthz", "/readyz", "/receipt"] {
            assert_eq!(route_http("GET", path, false, &st).status, "200 OK", "{path}");
        }
        // The long-lived proxy keeps its controls.
        st.read_only = false;
        assert_eq!(
            route_http("POST", "/control/passthrough?enabled=true", true, &st).status,
            "200 OK"
        );
    }

    #[test]
    fn the_tls_mode_is_read_from_the_settings_of_the_tests() {
        let mode = |url: &str, pgsslmode: &str| requested_tls(url, pgsslmode).map(|(_, mode)| mode);
        for (url, expected) in [
            ("postgresql://u@h/db?sslmode=require", Some(SslMode::Require)),
            ("postgresql://u@h/db?a=1&sslmode=verify-full", Some(SslMode::VerifyFull)),
            ("host=h sslmode='verify-ca'", Some(SslMode::VerifyCa)),
            ("postgresql+asyncpg://u@h/db?ssl=require", Some(SslMode::Require)),
            ("postgres://u@h/db?ssl=true", Some(SslMode::Require)),
            ("postgresql://u@h/db?sslmode=no-verify", Some(SslMode::Require)),
            ("postgresql://u@h/db?SSLMODE=Require", Some(SslMode::Require)),
            ("postgresql://u@h/db?sslmode=disable", Some(SslMode::Disable)),
            ("postgresql://u@h/db?sslmode=prefer&ssl=false", Some(SslMode::Prefer)),
            ("postgresql://u:sslmode@h/require", None),
            ("postgresql://u@h/db", None),
            ("", None),
        ] {
            assert_eq!(mode(url, ""), expected, "{url}");
        }
        assert_eq!(mode("postgresql://u@h/db", "require"), Some(SslMode::Require));
        assert_eq!(mode("postgresql://u@h/db?sslmode=disable", "require"), Some(SslMode::Disable));
        assert_eq!(requested_tls("postgresql://u@h/db", "prefer").unwrap().0, "PGSSLMODE");
    }

    #[test]
    fn tls_follows_the_client_unless_a_flag_says_otherwise() {
        use CliUpstreamTlsMode as Flag;
        use UpstreamTlsMode as Up;
        let plan = |mode, flag, wanted, same_machine| {
            let p = TlsPlan::new(mode, flag, wanted, same_machine);
            (p.upstream, p.plaintext_retry, p.offered)
        };
        let tap = |flag, wanted, same_machine| plan(ProxyMode::Audit, flag, wanted, same_machine);
        assert_eq!(tap(None, None, false), (Up::Mirror, true, true));
        assert_eq!(tap(Some(Flag::Auto), Some(SslMode::Prefer), false), (Up::Prefer, true, true));
        // Asked for on a network: never dropped without a word.
        assert_eq!(tap(None, Some(SslMode::Require), false), (Up::Prefer, false, true));
        assert_eq!(tap(None, Some(SslMode::Require), true), (Up::Prefer, true, true));
        assert_eq!(tap(None, Some(SslMode::VerifyFull), true), (Up::VerifyFull, false, true));
        assert_eq!(tap(None, Some(SslMode::Disable), true).0, Up::Disable);
        // As before v1.5.0, clients that can do without TLS get none if the flag makes the server's strict.
        assert_eq!(tap(Some(Flag::Require), None, true), (Up::Require, false, false));
        assert_eq!(tap(Some(Flag::VerifyFull), Some(SslMode::Require), true), (Up::VerifyFull, false, true));
        assert_eq!(tap(Some(Flag::Disable), Some(SslMode::Require), true), (Up::Disable, false, true));
        // `proxy` is as it was.
        assert_eq!(plan(ProxyMode::Proxy, None, None, true), (Up::Disable, false, false));
        assert_eq!(plan(ProxyMode::Proxy, Some(Flag::Auto), None, false), (Up::Mirror, false, false));
    }

    #[test]
    fn database_url_rewrite_url_form() {
        assert_eq!(
            rewrite_database_url("postgresql://app:s3cr%40t@db.internal:5432/shop?sslmode=disable", "127.0.0.1", 41234),
            "postgresql://app:s3cr%40t@127.0.0.1:41234/shop?sslmode=disable"
        );
        assert_eq!(
            rewrite_database_url("postgres://localhost/db", "127.0.0.1", 7000),
            "postgres://127.0.0.1:7000/db"
        );
        assert_eq!(
            rewrite_database_url("postgresql+psycopg://u@h1:1,h2:2/db", "127.0.0.1", 9),
            "postgresql+psycopg://u@127.0.0.1:9/db"
        );
        // These would win over the address, and bypass the tap.
        assert_eq!(
            rewrite_database_url("postgresql://u@/db?host=db&sslmode=disable&port=5433", "127.0.0.1", 9),
            "postgresql://u@127.0.0.1:9/db?sslmode=disable"
        );
        assert_eq!(rewrite_database_url("postgresql:///db?host=db", "::1", 9), "postgresql://[::1]:9/db");
    }

    #[test]
    fn database_url_rewrite_keyword_form() {
        assert_eq!(
            rewrite_database_url("host=db port=5432 user=app dbname=shop", "127.0.0.1", 6000),
            "host=127.0.0.1 port=6000 user=app dbname=shop"
        );
        assert_eq!(
            rewrite_database_url("user=app dbname=shop", "127.0.0.1", 6000),
            "user=app dbname=shop host=127.0.0.1 port=6000"
        );
    }

    #[test]
    fn bool_query_param_parsing() {
        assert_eq!(parse_bool_param("enabled=true", "enabled"), Some(true));
        assert_eq!(parse_bool_param("x=1&enabled=off", "enabled"), Some(false));
        assert_eq!(parse_bool_param("enabled=maybe", "enabled"), None);
        assert_eq!(parse_bool_param("", "enabled"), None);
    }

    #[test]
    fn http_routes_and_auth() {
        let st = HttpState {
            telemetry: Arc::new(Telemetry::new(ProxyMode::Proxy)),
            started_at: Instant::now(),
            control_token: Some("t0k".to_owned()),
            read_only: false,
        };
        assert_eq!(route_http("GET", "/healthz", false, &st).status, "200 OK");
        assert_eq!(route_http("GET", "/readyz", false, &st).status, "200 OK");
        assert_eq!(
            route_http("POST", "/control/passthrough?enabled=true", false, &st).status,
            "401 Unauthorized"
        );
        assert!(!st.telemetry.control.passthrough());
        assert_eq!(
            route_http("POST", "/control/passthrough?enabled=true", true, &st).status,
            "200 OK"
        );
        assert!(st.telemetry.control.passthrough());
        assert_eq!(
            route_http("POST", "/control/passthrough?enabled=bogus", true, &st).status,
            "400 Bad Request"
        );
        st.telemetry.control.begin_drain();
        assert_eq!(
            route_http("GET", "/readyz", false, &st).status,
            "503 Service Unavailable"
        );
        assert_eq!(route_http("GET", "/nope", false, &st).status, "404 Not Found");
    }

    #[test]
    fn paid_gate_free_local_and_public_required_private() {
        let private = r#"{"repository":{"private":true,"full_name":"acme/app"}}"#;
        let public = r#"{"repository":{"private":false,"full_name":"acme/app"}}"#;
        // Local runs are free, even with no event payload.
        assert!(!ci_license_required(false, None, None));
        assert!(!ci_license_required(false, Some("false"), Some(private)));
        // Public repositories are free in CI.
        assert!(!ci_license_required(false, Some("true"), Some(public)));
        // Private repositories require a licence in CI.
        assert!(ci_license_required(false, Some("true"), Some(private)));
        // Explicit flag forces it anywhere.
        assert!(ci_license_required(true, None, None));
        // Undeterminable visibility does not auto-require (action passes
        // --require-license explicitly for private repos as the backstop).
        assert!(!ci_license_required(false, Some("true"), None));
        assert!(!ci_license_required(false, Some("true"), Some("{}")));
        assert!(!ci_license_required(false, Some("true"), Some("not json")));
    }

    #[test]
    fn paid_gate_requires_ci_gate_feature() {
        use rowtrap_license::{License, Tier};
        let with = LicenseStatus::Licensed(License {
            tier: Tier::Pro,
            org: "Acme".to_owned(),
            exp: u64::MAX,
            features: vec![FEATURE_CI_GATE.to_owned()],
        });
        let without = LicenseStatus::Licensed(License {
            tier: Tier::Pro,
            org: "Acme".to_owned(),
            exp: u64::MAX,
            features: vec!["html_report".to_owned()],
        });
        assert!(license_satisfies_gate(&with, true));
        assert!(!license_satisfies_gate(&without, true));
        assert!(!license_satisfies_gate(&LicenseStatus::Community, true));
        // Not required: everything passes, including community mode.
        assert!(license_satisfies_gate(&without, false));
        assert!(license_satisfies_gate(&LicenseStatus::Community, false));
    }
}
