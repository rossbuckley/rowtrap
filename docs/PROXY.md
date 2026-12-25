# Rowtrap proxy and audit

The open-source core of Rowtrap (Apache-2.0, never licence-checked). If you only want to block N+1 regressions in CI,
the [README](../README.md) is all you need.

- [`rowtrap proxy`](#rowtrap-proxy) collapses N+1 waterfalls at runtime.
- [`rowtrap audit`](#rowtrap-audit-and-the-executive-report) forwards everything unmodified and reports what collapsing would save.

## How it works

**Problem.** ORMs turn one endpoint into hundreds of sequential round trips (`1 parent + N children + N×M grandchildren`).
At cloud database RTTs (≈2 ms Multi-AZ), latency is dominated by round trips, not query execution.
Fixing it means rewriting data-access code across every service, and new N+1s keep shipping.

Rowtrap is a single-binary PostgreSQL wire-protocol (pgwire v3) proxy. It detects N+1 waterfalls on the wire, speculatively
fetches the remaining children in one `CROSS JOIN LATERAL unnest($1)` batch, and serves the following child queries
from a per-connection, write-barrier-invalidated micro-buffer. No application, ORM or schema changes. Results are
byte-identical to querying PostgreSQL directly; anything Rowtrap cannot prove safe is forwarded untouched (fail closed).

```text
client ──pgwire──▶ Rowtrap ──pgwire (optional TLS)──▶ PostgreSQL
                   │ AST purity gate (sqlparser) → lineage ring → slow-start batch window → LATERAL batch
                   └ micro-buffer: per connection, flushed on any write / DDL / SET / set_config / tx-state change
```

## `rowtrap proxy`

```bash
rowtrap proxy --listen 0.0.0.0:6432 --upstream db.internal:5432 --metrics-listen 127.0.0.1:9432
```

| Flag | Default | Purpose |
|---|---|---|
| `--isolation burst\|tx-only` | `burst` | `burst`: speculate outside aborted transactions; `tx-only`: speculate only inside explicit transactions |
| `--burst-gap-ms` | 15 | idle gap after which the micro-buffer is flushed (bounds cross-connection staleness). `rowtrap ci-gate` defaults to 500, because it never serves buffered rows |
| `--pgbouncer-compat` | off | zero named backend statements/portals: every batch is `Parse("")→Bind→Execute→Sync` (PgBouncer < 1.21 / RDS Proxy transaction pooling) |
| `--inline-limit-max` | 1024 | bound `LIMIT $N` values `1..=N` are inlined as literals into a dedicated `__rowtrap_b_*_l<n>` statement (per-connection LRU of 32, evicted statements closed upstream); `0` disables |
| `--upstream-tls` | `disable` | `auto\|disable\|prefer\|require\|verify-ca\|verify-full`, with `--upstream-ca`, `--upstream-sni`. `audit` and `ci-gate` default to `auto` |
| `--tls-cert/--tls-key` | — | frontend TLS (answers `SSLRequest` with `S`) |
| `--drain-timeout-ms` | 5000 | graceful drain budget on SIGINT/SIGTERM |
| `--control-token` / `ROWTRAP_CONTROL_TOKEN` | unset | bearer token required for `POST /control/*` |
| `--sim-rtt-ms` | 0 | inject upstream RTT (benchmarks only) |

### Databases that require TLS

RDS for PostgreSQL 15 and later refuses plaintext connections by default. Run Rowtrap next to the app and let it make the TLS connection:

```bash
rowtrap proxy --listen 127.0.0.1:6432 --upstream mydb.example.eu-west-1.rds.amazonaws.com:5432 \
  --upstream-tls verify-full --upstream-ca global-bundle.pem
```

- **The app connects to Rowtrap without TLS** (`sslmode=disable`, or libpq's default). Keep that connection on one machine.
- **`--upstream-ca` is needed for RDS,** because Amazon signs these certificates with its own CA. `--upstream-tls require` without it encrypts, but doesn't check who the server is.
- **If the app needs TLS to Rowtrap too,** pass `--tls-cert` and `--tls-key`, and add `channel_binding=disable` to the app's connection settings. SCRAM channel binding ties a login to one TLS connection, and here there are two.
- **The host name is looked up once, at startup.** After a failover to another address, restart Rowtrap.

This is tested against a local PostgreSQL that forces TLS and SCRAM (`tests/tls_login_test.py`), not against RDS itself.

### TLS with `ci-gate` and `audit`

These need no flags. If a client asks for TLS, it gets it, with a self-signed certificate that Rowtrap makes in memory at each start. `--upstream-tls=auto` then does what the client's side does:

| Your tests connect with | Your tests → Rowtrap | Rowtrap → PostgreSQL |
|---|---|---|
| `sslmode=disable` | plain | plain |
| `prefer`, or nothing (libpq's default) | encrypted | encrypted if the server offers TLS |
| `require` | encrypted | encrypted if the server offers TLS; `ci-gate` prints a note if not |
| `verify-ca`, `verify-full` | the client refuses the certificate, unless you pass one that it trusts with `--tls-cert` and `--tls-key` | verified, with `--upstream-ca` if your own CA signed it |

`ci-gate` also reads `sslmode` from `DATABASE_URL`, or else from `PGSSLMODE`.

- **SCRAM channel binding can't work with TLS on both sides.** libpq uses it for password logins if the server offers it. For a server on the same machine, or if nothing asked for `require`, Rowtrap then makes its own connection without TLS and `ci-gate` prints a note. Otherwise it refuses the login and says what to change: `channel_binding=disable`, `PGCHANNELBINDING=disable`, or `sslmode=disable` with `--upstream-tls=require`.
- **With `--upstream-tls=prefer`, `require` or `verify-*`,** Rowtrap offers TLS to your tests only if `DATABASE_URL` or `PGSSLMODE` asks for `require` or more. Everything that can do without it then logs in over a plain local connection, also with SCRAM.
- **node-postgres checks certificates even with `sslmode=require`,** and so does Prisma 7, which uses it. `sslmode=no-verify` or `disable` works.
- **Not supported:** client certificates, and `sslnegotiation=direct` (PostgreSQL 17).

`tests/ci_gate_tls_test.py` runs the same tests with psycopg, psycopg2, asyncpg, node-postgres, pgx and lib/pq over each combination, and compares the reports.

### Production operations

| Endpoint / signal | Behavior |
|---|---|
| `GET /metrics` | JSON counters (frontend/backend/batch/buffer hits, stage timings, chains, `operations`, `quarantined_templates_total`) |
| `GET /healthz` | 200 while the process is alive |
| `GET /readyz` | 200; **503** once draining |
| `POST /control/passthrough?enabled=true\|false` | live fail-open kill-switch: at the next turn boundary every connection flushes its micro-buffer and lineage and forwards traffic without batching or synthetic replies; no socket is dropped. `false` resumes collapsing on the same connections |
| `SIGUSR1` | toggles the same kill-switch |
| `GET /control/quarantine`, `POST /control/quarantine/reset` | circuit breaker state: a template whose batch rewrite fails 3 consecutive times (backend error or schema mismatch) is quarantined process-wide to plain passthrough |
| `SIGINT` / `SIGTERM` | stop accepting (new connections refused), `/readyz` → 503, wait up to `--drain-timeout-ms` for in-flight turns to reach `ReadyForQuery`, refuse further turns with `57P01`, print the receipt, exit 0 |

Bind the metrics/control listener to a private interface or set `--control-token`; `/control/*` changes behavior.

## `rowtrap audit` and the executive report

Passive mode: every query is forwarded unmodified, and Rowtrap reports the N+1s it sees and what batching them *would* save.

```bash
rowtrap audit --listen 0.0.0.0:6432 --upstream db.internal:5432 \
  --html-out rowtrap-audit.html --json-out rowtrap-audit.json --est-rtt-ms 2.0
```

On shutdown it writes a single-file HTML report with no scripts, fonts or external URLs, so it is air-gap safe and
print-ready, plus a JSON version. Both contain:
- intercepted vs projected queries, collapse ratio and QPS reduction
- latency saved at `--est-rtt-ms`
- a waste summary: each chain's share of the observed queries and of the time they waited for PostgreSQL, measured on
  the wire, plus its call site if the SQL has [comments that name one](../README.md#what-the-waste-summary-shows)
- the top N+1 chains with formatted parent and child SQL plus the join key
- savings estimates for RDS Multi-AZ (instance-class downsize heuristic) and Aurora Serverless v2

**Loops over a connection pool.** From v1.3.0 on, `rowtrap audit` matches queries across connections, with the same index,
rules and [limits](../README.md#limits) as `ci-gate`. Two things follow from that:
- **The proxy can't make those savings.** It batches the queries of one connection. The projected totals and savings
  estimates include every N+1, so the report says how many of the eliminated queries can only be saved by fixing the code
  (`queries_eliminated_across_connections` in the JSON).
- **On live traffic, unrelated requests can look like one loop.** If one request lists authors while at least 3 others each
  load the books of one of them within 500 ms, that is reported as an N+1. Check a chain in the code before you act on it.

`--burst-gap-ms` sets the longest pause within a loop. The default is 15 ms on one connection, as in the proxy, and 500 ms
across connections, as in `ci-gate`.

Every Aurora input is a flag and is printed in the report: `--aurora-io-per-query`, `--aurora-io-usd-per-million` (0.20),
`--aurora-acu-seconds-per-query`, `--aurora-acu-hour-usd`, `--production-qps`. They are projections from observed traffic,
not billing data.

## Measured results

All numbers below are from the final verification run of `./scripts/prove_benchmark.sh` on one Apple M5 laptop
(10 cores: 4P+6E), PostgreSQL 17.10 (Homebrew), with client, Rowtrap and PostgreSQL co-located. For 2 ms RTT, the
baseline goes through a zero-rewrite `rowtrap audit` tap with the *same* `--sim-rtt-ms 2` as Rowtrap, so both sides pay
identical network cost. Each endpoint renders 50 orders → items → products → top-3 shipping events; every response is
compared byte-for-byte (JSON / SHA-256) against vanilla. Row C was re-measured on v1.0.2, which changed how audit
savings are attributed; the other rows are the v1.0.0 run.

| Benchmark | Client | Queries / request | p50 vanilla → Rowtrap | p50 speedup | p99 speedup | Gate |
|---|---|---|---|---|---|---|
| A1 0 ms RTT | Go pgx/v5 | 351.0 → 4.0 | 12.78 → 7.62 ms | 1.68x | 2.77x | pass |
| A2 0 ms RTT | SQLAlchemy 2 + psycopg 3 | 351.0 → 4.0 | 30.00 → 31.02 ms | 0.97x | 0.80x | pass (reduction gate only) |
| B1 2 ms RTT | SQLAlchemy 2 + psycopg 3 | 351.0 → 4.0 | 1378.39 → 44.16 ms | 31.21x | 24.29x | pass |
| B2 2 ms RTT | Go pgx/v5 | 351.0 → 4.0 | 1248.82 → 26.63 ms | 46.90x | 31.10x | pass |
| C audit | SQLAlchemy (10 users) | 3510 observed → 87 projected | — | — | — | pass |
| D 32 workers, 0 ms | Go pgx/v5 | 351.0 → 4.9 | 38.90 → 61.64 ms | 0.63x | 3.51x | **fail** (throughput 1.49x < 3.0x, p50 < 1.5x) |

What this shows, honestly:

- **Rowtrap wins where round trips cost something.** At 2 ms RTT, 98.9% of round trips disappear and endpoints get 24–47x faster.
- **At 0 ms on localhost the gain is small or negative** for a Python client. The ORM's own per-query CPU dominates, and a
  loopback round trip is nearly free.
- **Benchmark D fails its gates on this machine.** Measured CPU split during the Rowtrap phase: Go client ≈4.1 cores,
  Rowtrap ≈1.7, PostgreSQL ≈1. The co-located client alone costs ≈23 µs/query against ≈71 µs/query total for vanilla,
  which caps the throughput ratio near 3x even with a zero-cost proxy and database. Rowtrap does flatten tail latency
  (p99 3.51x better) because vanilla's PostgreSQL backends are starved unevenly.

### Plan preservation (`EXPLAIN (FORMAT JSON)`)

The batch keeps the per-key index path the original query used:

```text
$ rowtrap rewrite --sql "SELECT id, product_id, qty, price_cents FROM order_items WHERE order_id = 1501 ORDER BY id" --keys 1501,1502,1503
SELECT __rowtrap_k.__rowtrap_idx, __rowtrap_sub.* FROM unnest(ARRAY[1501, 1502, 1503]::bigint[]) WITH ORDINALITY AS __rowtrap_k(__rowtrap_val, __rowtrap_idx)
CROSS JOIN LATERAL (SELECT id, product_id, qty, price_cents FROM order_items WHERE order_id = __rowtrap_k.__rowtrap_val ORDER BY id) AS __rowtrap_sub
ORDER BY __rowtrap_k.__rowtrap_idx

EXPLAIN (FORMAT JSON) plan tree:
Nested Loop
  Function Scan
  Sort
    Index Scan using idx_order_items_order_id on order_items
```

## 20-second playground

```bash
docker compose up --build --abort-on-container-exit --exit-code-from demo
```

```bash
docker compose down -v
```

The stack runs:
- `postgres` (17-alpine, seeded on first boot from `scripts/seed.sql`)
- `baseline` (`rowtrap audit`, zero rewrite, 2 ms RTT)
- `rowtrap` (`rowtrap proxy`, 2 ms RTT, exposed on `127.0.0.1:6432` / `127.0.0.1:9432`)
- `demo`, which runs the unmodified SQLAlchemy endpoint from `tests/orm_benchmark.py` through all three. It prints query collapse, the JSON identity check and the p50 speedup, and exits non-zero if responses differ.

The first `--build` compiles Rowtrap in Docker, which takes minutes. "20 seconds" is the demo run itself. Both runs below
used 5 users, and every response was byte-identical to direct PostgreSQL:

| Run | Queries per request | p50 speedup | Demo time |
|---|---|---|---|
| This Docker stack, v1.0.2, on a laptop still busy from the build | 351 → 7.6 | 6.9x | 9.9 s |
| Same services run natively, v1.0.0 | 351 → 4.0 | 29.1x | 8.8 s |

## Supported drivers & protocol coverage

Verified bit-for-bit by `./scripts/prove_drivers.sh`:
- psycopg 3 (text and binary)
- node-postgres
- pgx/v5 (CacheStatement and DescribeExec, binary)
- SQLAlchemy 2 (via psycopg, in the benchmarks and the adversarial suite)

Batched when the statement is eligible (see the purity gate below):
- Simple Query
- Extended Query, with named or unnamed statements, sent as one `Parse/Bind/Describe/Execute/Sync` turn

Forwarded without batching:
- `COPY IN/OUT`
- `LISTEN/NOTIFY` (forwarded while idle)
- cancel requests
- SCRAM / MD5 / trust authentication

## Known limitations & safety boundaries

- **Snapshot semantics.** A child row served from the micro-buffer reflects the snapshot of the batch statement that
  fetched it. Under READ COMMITTED, a commit from *another* connection that lands mid-burst can be invisible to later
  iterations that vanilla PostgreSQL would have seen. Writes on the *same* connection always flush, and
  `--burst-gap-ms` bounds the window across connections. For strict semantics, use REPEATABLE READ / SERIALIZABLE
  transactions with `--isolation tx-only`, which speculates only inside explicit transactions. A READ COMMITTED
  transaction still has the intra-transaction window.
- **Fail-closed purity gate.** Only single-statement pure `SELECT`s with a top-level equality key are batched. The
  following are never rewritten:
  - writes, DDL, `SELECT … FOR UPDATE`, `SELECT INTO`, multi-statements
  - set operations, unsupported outer joins
  - session-state functions (`set_config`, `current_setting`, `current_user`, …)
  - built-in volatile functions (`random`, `clock_timestamp`, `nextval`, advisory locks, …)

  The volatile check is a denylist of built-ins: user-defined `VOLATILE` functions are not detected.
- **RLS / multi-tenant.** `SET`, `RESET`, `set_config`, `DISCARD` and `DEALLOCATE` flush the micro-buffer and the lineage ring.
- **Partial fetches** (`Execute` with `max_rows > 0`), cursors and portals spanning turns are passed through.
- **`--pgbouncer-compat`** re-parses the batch SQL on every batch round trip (no plan reuse). It is correct, but costs
  more planning time than named statements.
- **`LIMIT` inlining** only applies to a bare `LIMIT $N` / `LIMIT $N::int` used once, with a bound value in `1..=1024`.
  On this dataset it changes neither plan shape nor measured latency. `EXPLAIN ANALYZE` on executions 1–9 shows identical
  Index Scan plans for parameterized and literal `LIMIT`. It is a guard for skewed data, not a speedup here.
- **Circuit breaker** quarantine is process-wide and in-memory: it resets on restart or `POST /control/quarantine/reset`.
- **0 ms localhost** gains are small (see A2, D). The value is proportional to RTT × eliminated round trips.

## Build

```bash
cargo build --release
```

Produces `target/release/rowtrap` and `target/release/rowtrap-keygen`. Requires Rust ≥ 1.88 (edition 2024). TLS uses
rustls (aws-lc-rs, which needs a C toolchain and cmake).

## Verification

```bash
./scripts/setup_pg.sh
```

```bash
RUSTFLAGS="-D warnings" cargo test --workspace
```

```bash
./scripts/prove_equivalence.sh
```

```bash
./scripts/prove_drivers.sh
```

```bash
./scripts/prove_benchmark.sh
```

`setup_pg.sh` seeds the local `rowtrap` database. `prove_equivalence.sh` runs 20 adversarial differential tests against
vanilla PostgreSQL plus a disposable TLS instance on :55433. `prove_drivers.sh` runs the 5 driver wire tests, and
`prove_benchmark.sh` runs benchmarks A1–D.
