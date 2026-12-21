# STRIDE N+1 Gate

![STRIDE terminal demo](stride-terminal.gif)

**Your ORM — or an AI-generated PR — is quietly turning one page into hundreds of database round trips. STRIDE fails the PR that introduces it.**

For developers, CTOs and CISOs: see [SECURITY.md](SECURITY.md) — zero network egress, no telemetry, no licence phone-home, queries never leave your runner.

An N+1 waterfall is the classic silent regression: one query loads 50 orders, then your code fires one more query per order for its items, then one per item for its product. The tests pass, the page works — and production pays 351 sequential round trips where 4 would do. Code review rarely catches it, because the diff looks innocent: a lazy-loaded relation, a missing `selectinload` / `includes` / `Preload` — and AI coding assistants generate exactly this pattern constantly, because it reads correctly and passes every test.

STRIDE ci-gate runs your existing test suite behind a passive PostgreSQL audit tap. It watches the actual wire traffic, detects parent → repeated-child query chains, and **fails CI when a new N+1 chain appears**, naming the exact parent SQL, child SQL and join key. No code changes, no ORM plugin, no schema changes — if your tests talk to PostgreSQL, it works.

## Add it to GitHub Actions (under 5 lines)

```yaml
- uses: rossbuckley/stride@v1.0.2
  env: { DATABASE_URL: postgresql://postgres@127.0.0.1:5432/app_test }
  with: { upstream: "127.0.0.1:5432", test-command: "pytest -q", license-key: "${{ secrets.STRIDE_LICENSE_KEY }}" }
```

That's it. The action downloads a prebuilt binary (no Rust compile on your PR), rewrites `DATABASE_URL` to the tap, runs your tests, and appends the report to the job summary. Markdown, JUnit, JSON and self-contained HTML reports are written for your PR comments and test dashboards.

## What a failure looks like

```text
## ❌ STRIDE N+1 Gate: FAIL: N+1 policy violation

| Policy | Limit | Observed | Result |
|---|---:|---:|---|
| `max-n1-chains` | 0 | 1 | **FAIL** |

**51 queries intercepted → 5 projected with STRIDE** (46 eliminable)

#### Chain 1: `orders.id -> order_items.order_id` — **violates policy**
1 N+1 chain detected — 46 of 51 queries eliminable by batching/eager-loading

Parent:
SELECT id FROM orders WHERE user_id = $1 ORDER BY id LIMIT 50
Child (executed once per parent row):
SELECT id, product_id, qty FROM order_items WHERE order_id = $1 ORDER BY id

_Fix: eager-load the child relation (e.g. `selectinload` / `includes` / `Preload`)…_
```

Exit codes: `0` pass · `2` N+1 policy violation · your test command's own code if tests fail · `3` licence error · `4` internal error. Tune the policy with `max-n1-chains`, `max-eliminated-queries` and `max-amplification` if you want a ratchet instead of zero tolerance.

## Pricing

- **Free** for local runs and public repositories. Full gate, full reports.
- **£99 per team per year** for private repositories — one flat price, no per-seat maths, no "contact sales": [buy on Gumroad](https://buckleyross.gumroad.com/l/stride-ci-gate)
- You get a licence key; put it in your repo secrets as `STRIDE_LICENSE_KEY` and pass it as `license-key:` above. Verification is **offline** (Ed25519 signature checked in the binary) — no phone-home, no licence server, nothing to go down at 3am. The key is stripped from your test command's environment.
- Licence keys are minted manually and emailed within 24 hours of purchase (Gumroad's built-in keys are not used — your key is an offline-verifiable `stride1.…` token).
- Support: ross.buckley@icloud.com — async email, best effort, **no SLA**. This is a small, sharp tool, priced like one.

**Ask your manager to expense it** (copy-paste for Slack):
> Can I expense £99/year for STRIDE ci-gate? It fails PRs that introduce Postgres N+1 query waterfalls — the ORM/AI-generated kind that pass tests and review, then hammer prod.
> One flat team price, no per-seat maths, runs entirely in our CI with zero network egress: https://buckleyross.gumroad.com/l/stride-ci-gate
> Cheaper than one incident, and free to trial on a public repo first.

## Also in this repo: the STRIDE proxy & audit

The same binary includes the open-source core (Apache-2.0, never licence-checked): `stride proxy`, a PostgreSQL wire-protocol proxy that collapses N+1 waterfalls at runtime, and `stride audit`, a passive tap that reports what collapsing would save. Details below.

---

## The STRIDE proxy in detail

**Problem.** ORMs turn one endpoint into hundreds of sequential round trips (`1 parent + N children + N×M grandchildren`).
At cloud database RTTs (≈2 ms Multi-AZ), latency is dominated by round trips, not query execution.
Fixing it means rewriting data-access code across every service, and new N+1s keep shipping.

STRIDE is a single-binary PostgreSQL wire-protocol (pgwire v3) proxy. It detects N+1 waterfalls on the wire, speculatively
fetches the remaining children in one `CROSS JOIN LATERAL unnest($1)` batch, and serves the following child queries
from a per-connection, write-barrier-invalidated micro-buffer. No application, ORM or schema changes. Results are
byte-identical to querying PostgreSQL directly; anything STRIDE cannot prove safe is forwarded untouched (fail closed).

```text
client ──pgwire──▶ STRIDE ──pgwire (optional TLS)──▶ PostgreSQL
                   │ AST purity gate (sqlparser) → lineage ring → slow-start batch window → LATERAL batch
                   └ micro-buffer: per connection, flushed on any write / DDL / SET / set_config / tx-state change
```

## Measured results

All numbers below are from the final verification run of `./scripts/prove_benchmark.sh` on one Apple M5 laptop
(10 cores: 4P+6E), PostgreSQL 17.10 (Homebrew), with client, STRIDE and PostgreSQL co-located. For 2 ms RTT, the
baseline goes through a zero-rewrite `stride audit` tap with the *same* `--sim-rtt-ms 2` as STRIDE, so both sides pay
identical network cost. Each endpoint renders 50 orders → items → products → top-3 shipping events; every response is
compared byte-for-byte (JSON / SHA-256) against vanilla. Row C was re-measured on v1.0.2, which changed how audit
savings are attributed; the other rows are the v1.0.0 run.

| Benchmark | Client | Queries / request | p50 vanilla → STRIDE | p50 speedup | p99 speedup | Gate |
|---|---|---|---|---|---|---|
| A1 0 ms RTT | Go pgx/v5 | 351.0 → 4.0 | 12.78 → 7.62 ms | 1.68x | 2.77x | pass |
| A2 0 ms RTT | SQLAlchemy 2 + psycopg 3 | 351.0 → 4.0 | 30.00 → 31.02 ms | 0.97x | 0.80x | pass (reduction gate only) |
| B1 2 ms RTT | SQLAlchemy 2 + psycopg 3 | 351.0 → 4.0 | 1378.39 → 44.16 ms | 31.21x | 24.29x | pass |
| B2 2 ms RTT | Go pgx/v5 | 351.0 → 4.0 | 1248.82 → 26.63 ms | 46.90x | 31.10x | pass |
| C audit | SQLAlchemy (10 users) | 3510 observed → 87 projected | — | — | — | pass |
| D 32 workers, 0 ms | Go pgx/v5 | 351.0 → 4.9 | 38.90 → 61.64 ms | 0.63x | 3.51x | **fail** (throughput 1.49x < 3.0x, p50 < 1.5x) |

What this shows, honestly:

- **STRIDE wins where round trips cost something.** At 2 ms RTT, 98.9% of round trips disappear and endpoints get 24–47x faster.
- **At 0 ms on localhost the gain is small or negative** for a Python client. The ORM's own per-query CPU dominates, and a
  loopback round trip is nearly free.
- **Benchmark D fails its gates on this machine.** Measured CPU split during the STRIDE phase: Go client ≈4.1 cores,
  STRIDE ≈1.7, PostgreSQL ≈1. The co-located client alone costs ≈23 µs/query against ≈71 µs/query total for vanilla,
  which caps the throughput ratio near 3x even with a zero-cost proxy and database. STRIDE does flatten tail latency
  (p99 3.51x better) because vanilla's PostgreSQL backends are starved unevenly.

### Plan preservation (`EXPLAIN (FORMAT JSON)`)

The batch keeps the per-key index path the original query used:

```text
$ stride rewrite --sql "SELECT id, product_id, qty, price_cents FROM order_items WHERE order_id = 1501 ORDER BY id" --keys 1501,1502,1503
SELECT __stride_k.__stride_idx, __stride_sub.* FROM unnest(ARRAY[1501, 1502, 1503]::bigint[]) WITH ORDINALITY AS __stride_k(__stride_val, __stride_idx)
CROSS JOIN LATERAL (SELECT id, product_id, qty, price_cents FROM order_items WHERE order_id = __stride_k.__stride_val ORDER BY id) AS __stride_sub
ORDER BY __stride_k.__stride_idx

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
- `baseline` (`stride audit`, zero rewrite, 2 ms RTT)
- `stride` (`stride proxy`, 2 ms RTT, exposed on `127.0.0.1:6432` / `127.0.0.1:9432`)
- `demo`, which runs the unmodified SQLAlchemy endpoint from `tests/orm_benchmark.py` through all three. It prints query collapse, the JSON identity check and the p50 speedup, and exits non-zero if responses differ.

The first `--build` compiles STRIDE in Docker, which takes minutes. "20 seconds" is the demo run itself; run natively
against the same services it took 8.8 s (5 users, 351 → 4 queries per request, 29.1x p50). The Docker stack was validated
with `docker compose config`, but has not been run end to end in this release's verification: the Docker daemon was not
available on the verification machine.

## Build

```bash
cargo build --release
```

Produces `target/release/stride` and `target/release/stride-keygen`. Requires Rust ≥ 1.85 (edition 2024). TLS uses
rustls (aws-lc-rs, which needs a C toolchain and cmake).

## `stride proxy`

```bash
stride proxy --listen 0.0.0.0:6432 --upstream db.internal:5432 --metrics-listen 127.0.0.1:9432
```

| Flag | Default | Purpose |
|---|---|---|
| `--isolation burst\|tx-only` | `burst` | `burst`: speculate outside aborted transactions; `tx-only`: speculate only inside explicit transactions |
| `--burst-gap-ms` | 15 | idle gap after which the micro-buffer is flushed (bounds cross-connection staleness) |
| `--pgbouncer-compat` | off | zero named backend statements/portals: every batch is `Parse("")→Bind→Execute→Sync` (PgBouncer < 1.21 / RDS Proxy transaction pooling) |
| `--inline-limit-max` | 1024 | bound `LIMIT $N` values `1..=N` are inlined as literals into a dedicated `__stride_b_*_l<n>` statement (per-connection LRU of 32, evicted statements closed upstream); `0` disables |
| `--upstream-tls` | `disable` | `disable\|prefer\|require\|verify-ca\|verify-full`, with `--upstream-ca`, `--upstream-sni` |
| `--tls-cert/--tls-key` | — | frontend TLS (answers `SSLRequest` with `S`) |
| `--drain-timeout-ms` | 5000 | graceful drain budget on SIGINT/SIGTERM |
| `--control-token` / `STRIDE_CONTROL_TOKEN` | unset | bearer token required for `POST /control/*` |
| `--sim-rtt-ms` | 0 | inject upstream RTT (benchmarks only) |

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

## `stride audit` and the executive report

Passive mode: every query is forwarded unmodified, and STRIDE reports what collapsing *would* do.

```bash
stride audit --listen 0.0.0.0:6432 --upstream db.internal:5432 \
  --html-out stride-audit.html --json-out stride-audit.json --est-rtt-ms 2.0
```

On shutdown it writes a single-file HTML report with no scripts, fonts or external URLs, so it is air-gap safe and
print-ready, plus a JSON version. Both contain:
- intercepted vs projected queries, collapse ratio and QPS reduction
- latency saved at `--est-rtt-ms`
- the top N+1 chains with formatted parent and child SQL plus the join key
- savings estimates for RDS Multi-AZ (instance-class downsize heuristic) and Aurora Serverless v2

Every Aurora input is a flag and is printed in the report: `--aurora-io-per-query`, `--aurora-io-usd-per-million` (0.20),
`--aurora-acu-seconds-per-query`, `--aurora-acu-hour-usd`, `--production-qps`. They are projections from observed traffic,
not billing data.

## `stride ci-gate`: block N+1 regressions in CI

```bash
stride ci-gate --upstream 127.0.0.1:5432 --max-n1-chains 0 \
  --markdown-out n1-report.md --junit-out n1-junit.xml --json-out n1-report.json --html-out n1-report.html \
  -- pytest -q
```

- Starts a passive audit tap on an ephemeral localhost port. The test command gets `STRIDE_HOST`, `STRIDE_PORT`,
  `STRIDE_ADDR` and `STRIDE_METRICS_URL`, and an existing `DATABASE_URL` is rewritten (URL or `key=value` form) to the tap.
  Export `DATABASE_URL` in the environment; a `DATABASE_URL=… cmd` prefix inside the test command would bypass the tap.
- If your app reads `DB_HOST`/`DB_PORT` instead of `DATABASE_URL` (common in Django), point the port at the tap:
  `stride ci-gate … -- sh -c 'DB_PORT=$STRIDE_PORT exec python manage.py test'`
- Policies: `--max-n1-chains` (default 0), `--max-eliminated-queries`, `--max-amplification`. Amplification for a chain
  is child queries issued ÷ child queries STRIDE would need.
  Only chains where batching saves a round trip count, so test data needs at least 3 parent rows to reveal an N+1.
- Exit codes:
  - `0` pass
  - `2` N+1 policy violation
  - the test command's own exit code if the tests fail
  - `3` license error
  - `4` internal error
- Reports name the exact parent SQL, child SQL, join key (`orders.id -> order_items.order_id`), amplification and queries eliminated.

GitHub Actions (composite action at the repo root, `action.yml`, for Marketplace eligibility; `action/action.yml`
is kept in sync for the legacy path). It downloads the prebuilt Linux binary from the matching GitHub Release
(checksum-verified; falls back to building from source if the download is unavailable, or use `stride-bin` for your
own binary), appends the Markdown report to `$GITHUB_STEP_SUMMARY`, and on private repositories passes
`--require-license`:

```yaml
- uses: rossbuckley/stride@v1.0.2
  env:
    DATABASE_URL: postgresql://postgres@127.0.0.1:5432/app_test
  with:
    upstream: 127.0.0.1:5432
    test-command: pytest -q
    max-n1-chains: "0"
    license-key: ${{ secrets.STRIDE_LICENSE_KEY }}
```

## Licensing

The core (`proxy`, `audit`, `rewrite`) is Apache-2.0 and never checks a license or nags. `ci-gate` is **free for
local runs and public repositories**, and requires a licence key (£99/team/year, see Pricing above) on **private
CI repositories** — detected from the GitHub event payload, or forced anywhere with `--require-license`. A supplied
key (`--license-key` or `STRIDE_LICENSE_KEY`) is verified offline against the Ed25519 public key embedded in the binary
(there is no runtime override); when a key is required it must carry the `ci_gate` feature.
Forged, tampered or expired keys are rejected with exit 3. The key is stripped from the test command's environment.

- Token format: `stride1.<base64url(payload)>.<base64url(sig)>`
- Payload: `{"tier":"pro"|"enterprise","org":…,"exp":<unix>,"features":["ci_gate","html_report","enterprise_ha"]}`

```bash
stride-keygen keypair --out signing.key
```

```bash
stride-keygen mint --signing-key signing.key --tier pro --org "Acme" --days 365
```

```bash
stride license status --license-key "$TOKEN"
```

## Supported drivers & protocol coverage

Verified bit-for-bit by `./scripts/prove_drivers.sh`:
- psycopg 3 (text and binary)
- node-postgres
- pgx/v5 (CacheStatement and DescribeExec, binary)
- SQLAlchemy 2 (via psycopg, in the benchmarks and the adversarial suite)

The following pass through without batching:
- Simple and Extended Query, named and unnamed statements
- pipelined `Parse/Bind/Describe/Execute/Sync`
- `COPY IN/OUT`
- `LISTEN/NOTIFY` (forwarded while idle)
- cancel requests
- SCRAM / MD5 / trust auth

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

`setup_pg.sh` seeds the local `stride` database. `prove_equivalence.sh` runs 20 adversarial differential tests against
vanilla PostgreSQL plus a disposable TLS instance on :55433. `prove_drivers.sh` runs the 5 driver wire tests, and
`prove_benchmark.sh` runs benchmarks A1–D.

## License

Apache License 2.0, see [LICENSE](LICENSE).
