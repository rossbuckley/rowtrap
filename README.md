# STRIDE: the Postgres production-safety gate for CI

[![smoke](https://github.com/rossbuckley/stride/actions/workflows/smoke.yml/badge.svg?branch=main)](https://github.com/rossbuckley/stride/actions/workflows/smoke.yml)

![STRIDE terminal demo](stride-terminal.gif)

**Your tests pass, the review looks fine, and production Postgres falls over anyway. STRIDE fails the build first.**

STRIDE runs your existing tests and migrations behind a passive PostgreSQL tap and checks the real traffic for three things:

| Check | What it catches | Default |
|---|---|---|
| **N+1 queries** | one query for 50 orders, then one more per order for its items | on |
| **Unbounded `SELECT`s** | a query with no `LIMIT` that returns 1,000 rows or more | on |
| **Dangerous migration locks** | `CREATE INDEX` without `CONCURRENTLY`, and other DDL that blocks a live table | opt-in |

Each failure shows the SQL, with values hidden, and says how to fix it. There is no ORM plugin, nothing to change in your code, and no extra queries against your database. STRIDE makes **no outbound requests**: there is no STRIDE server to send anything to.

[Quick start](#quick-start) · [Migrations](#check-your-migrations) · [Coding agents](#self-healing-loop-for-claude-code--cursor-grok-build) · [Example failures](#what-a-failure-looks-like) · [Existing problems](#already-have-problems) · [Tested on real suites](#tested-on-real-suites) · [Limits](#limits) · [Pricing](#pricing) · [Security](SECURITY.md)

## Quick start

Replace your test step with this:

```yaml
- uses: rossbuckley/stride@v1.1.2
  env:
    DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
  with:
    upstream: "127.0.0.1:5432"
    test-command: "pytest -q"
    license-key: ${{ secrets.STRIDE_LICENSE_KEY }} # private repositories only
```

STRIDE points `DATABASE_URL` at the tap, runs your tests, and adds the report to the job summary. On x86-64 Linux it downloads a prebuilt static binary, which also runs on older distributions and Alpine, and stops if the checksum can't be verified. (In a container job the action needs `bash` and `curl`.) Other runners build it from source, which needs a Rust toolchain.

<details>
<summary><b>Full workflow with a PostgreSQL service</b> (copy, paste, adjust the install step)</summary>

```yaml
name: tests
on: [push, pull_request]

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:17
        env:
          POSTGRES_PASSWORD: postgres
          POSTGRES_DB: app_test
        ports: ["5432:5432"]
        options: >-
          --health-cmd pg_isready
          --health-interval 5s
          --health-timeout 5s
          --health-retries 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install -r requirements.txt

      - uses: rossbuckley/stride@v1.1.2
        env:
          DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
        with:
          upstream: "127.0.0.1:5432"
          test-command: "pytest -q"
          license-key: ${{ secrets.STRIDE_LICENSE_KEY }} # private repositories only
```

</details>

### Django, or any app that reads `DB_HOST` / `DB_PORT`

If your settings don't use `DATABASE_URL`, pass the tap's port instead:

```yaml
- uses: rossbuckley/stride@v1.1.2
  env:
    DB_HOST: "127.0.0.1"
  with:
    upstream: "127.0.0.1:5432"
    test-command: "DB_PORT=$STRIDE_PORT python manage.py test"
    license-key: ${{ secrets.STRIDE_LICENSE_KEY }} # private repositories only
```

### Check your migrations

Turn on `block-unsafe-ddl` in the step that runs your migrations:

```yaml
- uses: rossbuckley/stride@v1.1.2
  env:
    DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
  with:
    upstream: "127.0.0.1:5432"
    test-command: "alembic upgrade head"
    block-unsafe-ddl: "true"
    license-key: ${{ secrets.STRIDE_LICENSE_KEY }} # private repositories only
```

It flags `CREATE INDEX` and `DROP INDEX` without `CONCURRENTLY`, `FOREIGN KEY` and `CHECK` constraints added without `NOT VALID`, and `ALTER COLUMN … TYPE`.

**Start from a database that already has your main branch's schema**, so that the new migrations are checked against tables your app already uses. A table created earlier in the same run is exempt, because no deployed code can be using it yet. If you replay your full history on an empty database, that is every table: the step passes, but it has checked nothing. The report says how many statements were exempt.

## Self-Healing Loop for Claude Code & Cursor (Grok Build)

Coding agents write N+1s that pass every test. Give yours the [STRIDE skill](skills/stride-gate/SKILL.md): after it changes database code, it runs your tests behind STRIDE, reads the findings, fixes the cause and runs again until the result is clean. An optional hook runs the check even if the agent forgets.

Local agent runs are free and need no licence key. STRIDE makes no outbound requests. Setup for Claude Code, Cursor, Codex CLI and Gemini CLI is in [docs/AGENTS.md](docs/AGENTS.md).

## What a failure looks like

These are unedited v1.1.2 reports. Values are hidden by default: strings show as `'?'` and numbers as `?`. Each of these builds exits `2`.

**N+1**, from [`lazy_n1_test.py`](tests/ci_gate_fixtures/lazy_n1_test.py), a test that passes while running 51 queries:

````markdown
## ❌ STRIDE Gate: FAIL: N+1 policy violation

`python3 lazy_n1_test.py` | license: **community** | STRIDE 1.1.2

| Policy | Limit | Observed | Result |
|---|---:|---:|:---:|
| `max-n1-chains` | 0 | 1 | **FAIL** |
| `max-unbounded-rows` | 1000 | none | pass |

**51 queries intercepted → 5 with STRIDE** (46 eliminated, 10.20x collapse, 90.2% fewer backend round trips; ~92.0 ms saved at 2.0 ms RTT).

### Detected N+1 waterfall chains

#### Chain 1: `orders.id -> order_items.order_id` — **violates policy**
50 child queries for one parent result → 4 with STRIDE (3 batched) — **12.5x amplification**, 46 round trips eliminated

Parent:
```sql
SELECT id
FROM orders
WHERE user_id = $1
ORDER BY id
LIMIT ?
```
Child (executed once per parent row):
```sql
SELECT id, product_id, qty
FROM order_items
WHERE order_id = $1
ORDER BY id
```

_Fix: eager-load the child relation (e.g. `selectinload` / `includes` / `Preload`) or fetch children with `WHERE order_id = ANY($1)` once per parent result._
````

**Unbounded `SELECT`**, from [`unbounded_select_test.py`](tests/ci_gate_fixtures/unbounded_select_test.py) (excerpt):

````markdown
### Unbounded SELECTs

**1050 rows returned without a `LIMIT`** (1 execution(s) at or above the threshold)
```sql
SELECT id, email
FROM users
WHERE id <= $1
ORDER BY id
```
_Fix: Add a LIMIT and paginate, or stream the rows with a cursor. The result grows with the table, so production returns far more than the test data does._
````

**Migration lock**, from [`migration_test.py`](tests/ci_gate_fixtures/migration_test.py) (excerpt, first of five findings):

````markdown
### Dangerous migration locks

**CREATE INDEX without CONCURRENTLY**: Takes a SHARE lock: every write to the table waits until the index is built.
```sql
CREATE INDEX idx_t_ref ON stride_gate_fixture.t (ref)
```
_Fix: Use CREATE INDEX CONCURRENTLY, outside a transaction._
````

The same results are written as JUnit XML, JSON and a self-contained HTML page. The file paths and exit code are also available as step outputs, including when the gate fails the build.

## Already have problems?

Record them once, and STRIDE fails only on new ones. *(New in v1.2.0, which isn't released yet. To try it now, build from `main`: `cargo install --locked --git https://github.com/rossbuckley/stride stride-cli`.)*

**1. Write a baseline** from your whole test suite, and commit it:

```bash
stride ci-gate --write-baseline .stride-baseline.json -- pytest -q
```

**2. Use it in CI:**

```yaml
baseline: .stride-baseline.json
```

From then on, every N+1 and unbounded `SELECT` that isn't in the file fails the build, even if you fixed another one in the same pull request. The report counts what was suppressed, and lists entries that didn't fire. If those are fixed, write the baseline again, so they can't come back unnoticed.

- **Test data doesn't matter.** An entry is the shape of a query, not how often it ran or how many rows it returned. If you change the query itself, it counts as new.
- **No values in the file.** It holds table and column names and SQL with every literal replaced by `?`: no comments, times or local paths. It is sorted, so diffs are easy to review. Check them like code: adding an entry silences a finding.
- **It can't fail quietly.** A missing, invalid or hand-edited baseline stops the build with exit code `4`, before your tests run.
- **Migration locks are never baselined.**

You can also set a ceiling with `max-n1-chains`, but that is only a count: fixing one chain and adding another keeps the build green. If an existing export legitimately returns many rows, you can raise `max-unbounded-rows`, or set it to `"0"` to turn that check off.

## Tested on real suites

We ran v1.1.1 against two open-source projects, with the default settings, unmodified and then with N+1s planted in their code:

| Project | Stack | Tests passing behind STRIDE | False positives | Planted N+1s caught |
|---|---|---:|---:|---:|
| [healthchecks](https://github.com/healthchecks/healthchecks) | Django, psycopg 3 | 1,806 of 1,806 | 0 | 2 of 2 |
| [full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) | FastAPI, SQLModel / SQLAlchemy, psycopg 3 | 58 of 58 | 0 | 1 of 1 |

No test broke and there were no wire errors. The planted N+1s were a role-named foreign key (`api_check.id -> api_ping.owner_id`), the same lookup below a `UNION` parent query, and a lazy many-to-one (`item.owner_id -> user.id`). For two of the three we also added a few rows to the test data, to reach the 3-row minimum below. "False positives" covers both default checks, N+1 and unbounded `SELECT`. These projects are not affiliated with STRIDE.

## Limits

- **PostgreSQL only.**
- **N+1: your tests have to exercise the loop with at least 3 different parent rows.** With one or two rows, batching saves nothing, so STRIDE reports nothing.
- **N+1: very slow loops need a setting.** A loop is only recognised if the pause between its queries stays under 500 ms. If your tests do slower work on each row, raise `burst-gap-ms`.
- **N+1: loops spread over a connection pool are found from v1.2.0,** which isn't released yet. v1.1.2 tracks each connection separately, so it misses or undercounts `Promise.all` over a Node pool, or goroutines in Go. From v1.2.0, STRIDE also matches queries across connections that use the same database and user, with stricter rules than on a single connection:
  - **The column has to name the parent table,** like `author_id` for `authors`. A role name like `owner_id` is matched across connections only if the keys are UUIDs, because small ids are the same in every table.
  - **No more than `burst-gap-ms` (500 ms) may pass** between the parent query and the first child query, or between two child queries.
  - **Each parent query has to return at least 3 different keys.** In a chain like post → author → profile, a level that fetches one row per query is found, but not the level below it.
  - **Parallel tests should not share a database.** If one test lists authors while others each look up a different author's books, that looks exactly like an N+1. Give each worker its own database, as `pytest-django` does with `-n`. Requests within one test can look the same: one lists books, and then at least 3 of their authors sign in.
  - **Re-reading a table by the column it was listed by is ignored,** for small ids and UUIDs alike: a query that lists users, then one `WHERE users.id = …` per user. Unrelated requests do the same when they check who is signed in. On a single connection it is still reported, as in v1.1.2. An app that re-reads the signed-in user can therefore still be flagged now and then, when its pool happens to reuse the connection that ran the list. Self-references such as `categories.id` → `categories.parent_id` use another column, so they follow the first rule above.
  - **STRIDE remembers the last 256 parent results, up to 16 MiB,** across all connections, databases and users. When that is full, the oldest result is dropped first, even if its loop is still running. Under very heavy parallel load, an N+1 can then be missed or undercounted, without a warning.
  - **STRIDE follows at most 4,096 possible loops across connections** (16 groups of 256). When a group is full, the one that has been idle longest is dropped. On a single connection, it compares possible parents for up to 512 loops whose column doesn't name the parent, and starts over when that is full. Chains it has already found stay in the report.
- **N+1: the parent can be a guess if ids are small and the column doesn't name it.** For a column like `assigned_object_id`, STRIDE picks the parent whose ids fit the loop best, and otherwise the most recent one. If two tables fit equally well, the reported parent can be the wrong one. The child query in the report is still right. (v1.1.2 always takes the most recent one.)
- **N+1: some query forms are not matched:** `IN (…)` or `= ANY(…)` with a single id, `SELECT EXISTS (…)`, `SELECT … FOR UPDATE`, SQL-level `PREPARE`/`EXECUTE`, and one `INSERT` per row.
- **N+1: loops that also write are missed.** A write on the same connection between the reads resets detection, because those reads can't safely be batched. Across connections, writes don't reset it, so such a loop can be reported.
- **Unbounded `SELECT`: your test data has to reach the threshold.** STRIDE counts the rows a query really returned; it doesn't guess from the SQL. If your fixtures are small, lower `max-unbounded-rows`, for example to `"100"`. Any `LIMIT` counts as a bound, however large. Catalog queries, migration bookkeeping tables, `COPY` and cursors are ignored.
- **Migration locks: only the statements listed above are checked,** and only when they are sent as SQL. `SET NOT NULL`, `UNIQUE` constraints, `REINDEX`, `VACUUM FULL` and a foreign key added inline with a new column are examples of risky statements it does not check. DDL inside a `DO` block or a function is not seen. New tables are recognised by schema and name, and a `search_path` set in the connection options is not seen. STRIDE can't know how big your production table is, so it also flags changes that would be quick on a small one.
- **Large, query-heavy suites run slower.** The healthchecks suite (about 56,000 queries) took roughly 45% longer behind STRIDE, measured on v1.0.1 on a laptop. The FastAPI suite showed no measurable change. Matching across connections (from v1.2.0) lowered throughput by a further 10% or so in a stress test with 32 busy connections.
- **Plain connections only.** The tap doesn't offer TLS to your tests, so `sslmode=require` in `DATABASE_URL` fails, with a hint. Use `sslmode=disable` for this step.
- **Reports list at most 500 unbounded `SELECT`s and 500 migration statements.** If there are more, the report says so and gives the total.
- **Projected savings can shift by a query or two between runs** on a busy machine, so prefer `max-n1-chains` over exact query budgets.

## Configuration

| Action input | CLI flag | Default | Purpose |
|---|---|---|---|
| `upstream` | `--upstream` | required (CLI: `127.0.0.1:5432`) | PostgreSQL `host:port` your tests normally use |
| `test-command` | after `--` | required | command to run behind the tap |
| `max-n1-chains` | `--max-n1-chains` | `0` | N+1 chains allowed |
| `max-unbounded-rows` | `--max-unbounded-rows` | `1000` | fail when a `SELECT` without `LIMIT` or `FETCH FIRST` returns at least this many rows; `0` turns the check off |
| `baseline` | `--baseline` | none | file of known N+1s and unbounded `SELECT`s that don't fail the build ([how](#already-have-problems)); from v1.2.0 |
| — | `--write-baseline` | — | write that file from this run, and pass if the tests passed; from v1.2.0 |
| `block-unsafe-ddl` | `--block-unsafe-ddl` | `false` | fail on migration statements that take dangerous locks |
| `max-eliminated-queries` | `--max-eliminated-queries` | unlimited | redundant queries allowed |
| `max-amplification` | `--max-amplification` | unlimited | child queries issued ÷ child queries needed, per chain |
| `burst-gap-ms` | `--burst-gap-ms` | `500` | longest pause, in milliseconds, between two queries of the same loop |
| `allow-zero-queries` | `--allow-zero-queries` | `false` | pass even when no query went through the tap |
| — | `--show-sql-literals` | off | show real values in reported SQL, for local debugging; deliberately not an action input |
| `license-key` | `--license-key` | — | required on private repositories |
| `report-dir` | `--markdown-out`, `--junit-out`, `--json-out`, `--html-out` | `$RUNNER_TEMP/stride-n1` | where reports are written |

Your test command also receives `STRIDE_HOST`, `STRIDE_PORT` and `STRIDE_ADDR`. Set `DATABASE_URL` in `env:` as shown above. Setting it inside `test-command` would bypass the tap.

**If the gate exits `4` with `0 queries intercepted`,** your tests passed but never went through the tap, so nothing was checked. Set `DATABASE_URL` in `env:`, or pass `DB_PORT=$STRIDE_PORT` as in the Django example. For a suite that really runs no queries, set `allow-zero-queries: "true"`.

| Exit code | Meaning |
|---|---|
| `0` | tests passed, policy passed |
| `2` | tests passed, but a check failed: N+1, unbounded `SELECT` or migration lock |
| `3` | licence error |
| `4` | nothing was checked: no queries went through the tap, the baseline file is missing or invalid, or an internal error |
| other | your test command failed; its own exit code is kept |

## Run it locally or in other CI

Local runs are free and need no key. On a Mac with Apple Silicon:

```bash
sudo mkdir -p /usr/local/bin && curl -fsSL https://github.com/rossbuckley/stride/releases/download/v1.1.2/stride-macos-arm64.tar.gz | sudo tar -xz -C /usr/local/bin
```

On x86-64 Linux, download the static binary from [Releases](https://github.com/rossbuckley/stride/releases/latest). Anywhere else, including Intel Macs, build it (needs Rust, a C toolchain and cmake):

```bash
cargo install --locked --git https://github.com/rossbuckley/stride --tag v1.1.2 stride-cli
```

Then run your tests behind it:

```bash
stride ci-gate --upstream 127.0.0.1:5432 --html-out n1-report.html -- pytest -q
```

## Pricing

**Free:** local runs, Claude Code and Cursor (Grok Build) agent runs, and public repositories. You get the full gate and full reports, with no licence key.

- **Private-repo CI gate: $499/org/year** (+ applicable tax; one-time annual payment, no auto-renewal; Stripe checkout billed by Crucible Governance). One flat price covers unlimited private repositories. [Buy with Stripe](https://buy.stripe.com/aFaeVfdho1sI8Z7bQo3ks00). You get an offline Ed25519 licence key by email, an automatic PDF invoice from Stripe, and support by email at ross.buckley@icloud.com: best effort, no SLA.
  Keys usually arrive within a few hours (24 hours at most). **Try it first:** email ross.buckley@icloud.com for a free 14-day evaluation key for your private repos. If you buy and STRIDE doesn't work on your stack, you get a full refund within 14 days.
- **Active production proxy (early access): $249/month per cluster.** `stride proxy` in this repo is open source (Apache-2.0) and free to run yourself: see [docs/PROXY.md](docs/PROXY.md). It rewrites N+1 queries as they run, with no application code changes. Early access is for the upcoming **commercial production sidecar**: a 14-day read-only shadow-mode ROI report, fail-open guardrails and commercial support. Email ross.buckley@icloud.com to join.
- **OEM / engine licensing.** The underlying `pgwire` v3 engine, written in Rust, is available for commercial OEM licensing.

Your CI licence key starts with `stride1.` Save it as a repository secret named `STRIDE_LICENSE_KEY` and pass it as `license-key`. It is verified offline, inside the binary, against an embedded Ed25519 public key that can't be overridden at runtime. There is no licence server. STRIDE removes the key from your test command's environment, though other processes on the same runner could still read it ([details](SECURITY.md#licence-key)).

**Ask your manager to expense it** (copy and paste for Slack):
> Can I expense $499/year for STRIDE? It fails builds on Postgres problems that pass tests and review, then hurt prod: N+1 queries, unbounded SELECTs and migrations that lock live tables.
> One flat price covers every private repo in our organisation, with an invoice from Stripe. It runs entirely in our own CI and makes no outbound requests: https://buy.stripe.com/aFaeVfdho1sI8Z7bQo3ks00
> It's free on public repos and locally, so we can try it first.

## Security

STRIDE runs inside your own runner, makes no outbound requests, and hides the values in the SQL it reports. GitHub itself stores your job logs and the job summary, and on a public repository anyone can read them, including table and column names. [SECURITY.md](SECURITY.md) covers this and what STRIDE doesn't protect against.

To check that a downloaded release was built by this repository's public workflow:

```bash
gh attestation verify stride-linux-x86_64.tar.gz --repo rossbuckley/stride
gh attestation verify stride-macos-arm64.tar.gz --repo rossbuckley/stride
```

## Also in this repo

The same binary includes `stride proxy`, which collapses N+1s at runtime, and `stride audit`, which reports what that would save. Both are open source and never ask for a licence. Architecture, benchmarks and supported drivers are in [docs/PROXY.md](docs/PROXY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE).
