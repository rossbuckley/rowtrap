# Rowtrap: the Postgres production-safety gate for CI

[![smoke](https://github.com/rossbuckley/rowtrap/actions/workflows/smoke.yml/badge.svg?branch=main)](https://github.com/rossbuckley/rowtrap/actions/workflows/smoke.yml)

**Rowtrap runs your existing tests and migrations behind a PostgreSQL wire-protocol tap, and fails the build when what they really do would hurt production.** It is a single binary, written in Rust, for CI and for local use by you or your coding agent.

> **See it live in CI, on two public pull requests:**
>
> - **[Copilot fixes its own N+1](https://github.com/rossbuckley/rowtrap-proof-card-demo/pull/3).** GitHub Copilot's tests passed, but Rowtrap failed the check: 10 child queries, exit `2`. Copilot was asked to fix it, pushed one batched query, and the check passed. [The full story](#pair-with-github-copilot)
> - **[An unsafe lock and an N+1 on one card](https://github.com/rossbuckley/rowtrap-proof-card-demo/pull/5).** In this manual showcase, a plain `CREATE INDEX` and an N+1 fail together, and the check passes once both are fixed.
>
> Both ran on v1.4.3. The [first demo](https://github.com/rossbuckley/rowtrap-proof-card-demo/pull/1), on v1.4.1, shows an N+1 only.

## Pair with GitHub Copilot

Copilot reads source code; Rowtrap watches the Postgres wire.
When an AI-authored PR introduces an N+1 loop or unsafe migration lock, the configured gate can block merge and give Copilot SQL evidence to fix it.
Rowtrap then checks the fix against the observed test traffic; Copilot may still need a human.
Copy the [Copilot agent](.github/agents/rowtrap-fixer.agent.md) and follow the [setup guide](docs/COPILOT_AUTOFIX.md).

**A real example, on v1.4.3.** [Issue #2](https://github.com/rossbuckley/rowtrap-proof-card-demo/issues/2) asked Copilot for an endpoint that lists 10 customers with their orders, and for an index. It also told Copilot to reuse an existing helper that loads one customer's orders at a time.

1. [Copilot's pull request](https://github.com/rossbuckley/rowtrap-proof-card-demo/pull/3) created the index with `CREATE INDEX CONCURRENTLY`, and its 4 tests passed. But the endpoint had an N+1, so Rowtrap [failed the check](https://github.com/rossbuckley/rowtrap-proof-card-demo/actions/runs/51676390177) (exit 2): 10 child queries, 3.3x amplification, 0 dangerous locks.
2. A comment asked Copilot to fix it. Copilot fetched the Proof Card and pushed one batched query.
3. Rowtrap [passed the fix](https://github.com/rossbuckley/rowtrap-proof-card-demo/actions/runs/51677845498) (exit 0): 6 tests, 20 queries instead of 29, 0 chains.

The comment and the go-ahead for both CI runs were manual steps.

**Both checks on one card.** In a [manual showcase](https://github.com/rossbuckley/rowtrap-proof-card-demo/pull/5), a plain `CREATE INDEX` and an N+1 [fail together](https://github.com/rossbuckley/rowtrap-proof-card-demo/actions/runs/51677384875) (exit 2): 1 dangerous lock, 10 child queries, 3.3x amplification, with all 3 tests passing. With `CREATE INDEX CONCURRENTLY` and one batched query, the same tests [pass the check](https://github.com/rossbuckley/rowtrap-proof-card-demo/actions/runs/51677504050) (exit 0): 14 queries instead of 23.

What a query counter inside your app doesn't tell you:

- **Which locks a migration piles up.** After an `ALTER TABLE`, a `CREATE INDEX` in the same transaction blocks reads too, not only writes: PostgreSQL keeps the `ACCESS EXCLUSIVE` lock until `COMMIT`. Rowtrap [follows the whole transaction](#check-your-migrations).
- **Which queries are one loop** when a connection pool spreads them out, whatever your language or ORM.
- **What an AI-written change does to the database,** before anyone reviews it. Fixed rules decide, not another model, and [your agent gets the findings](#claude-code-and-cursor) to fix first.

| Check | What it catches | Default |
|---|---|---|
| **N+1 queries** | one query for 50 orders, then one more per order, even when a connection pool spreads the loop out | on |
| **Possible loops** | a query that repeats with 5 or more different values, but without a known parent query | [listed only](#possible-loops) |
| **Unbounded `SELECT`s** | a query with no `LIMIT` that returns 1,000 rows or more | on |
| **Dangerous migration locks** | `CREATE INDEX` without `CONCURRENTLY`, and other DDL that blocks a live table | [opt-in](#check-your-migrations) |

**The gate runs in CI and local dev only, never in front of production.** It makes **no outbound requests** and has no telemetry. It forwards your tests' queries unchanged and sends none of its own.

**It reads the wire, not your code,** so there is no plugin and nothing to change in your app. If your queries already carry SQL comments that say where they come from, the report [names the call site](#what-the-waste-summary-shows) too. Tested with Go (`pgx`, `lib/pq`), Node (`pg`, Prisma) and Python (psycopg 2 and 3, `asyncpg`; Django, SQLAlchemy / FastAPI).

**Free** locally and on public repositories. Private repositories: **$499 per organisation per year**, flat.

> **Rowtrap was called STRIDE until v1.4.0.** Licence keys, baselines and the old `STRIDE_*` settings keep working. [What to change](#coming-from-stride)

[Quick start](#quick-start) · [Existing problems](#already-have-problems) · [Migrations](#check-your-migrations) · [Recipes](#real-world-recipes) · [Coding agents](#claude-code-and-cursor) · [Compared](#how-rowtrap-differs) · [Test results](#tested-on-real-suites) · [Limits](#limits) · [FAQ](docs/FAQ.md) · [Pricing](#pricing) · [Security](SECURITY.md)

![Rowtrap terminal demo](rowtrap-terminal.gif)

## Quick start

**In GitHub Actions,** replace your test step with this:

```yaml
- uses: rossbuckley/rowtrap@v1.5.0
  env:
    DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
  with:
    upstream: "127.0.0.1:5432"
    test-command: "npm test"
    license-key: ${{ secrets.ROWTRAP_LICENSE_KEY }} # private repositories only
```

| Your stack | `test-command` |
|---|---|
| Node | `npm test` |
| Go | `go test -p 1 ./...` (`-p 1` because packages that share a test database [shouldn't run in parallel](#limits)) |
| Python | `pytest -q` |
| Django, or any app that reads `DB_PORT` | [see below](#django-or-any-app-that-reads-db_host--db_port) |

**On your machine,** [install the binary](#run-it-locally-or-in-other-ci), then:

```bash
DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/app_test rowtrap ci-gate -- npm test
```

**On an older codebase, start with a baseline.** Record today's findings once, commit the file, and only new ones fail the build:

```bash
DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/app_test rowtrap ci-gate --write-baseline .rowtrap-baseline.json -- npm test
```

Then add `baseline: .rowtrap-baseline.json` to the action. [How baselines work](#already-have-problems).

### How the action works

Rowtrap points `DATABASE_URL` at the tap, runs your tests, and adds the report to the job summary. The report opens with a **Database Proof Card**: one table with the verdict, the number of queries, N+1s and possible loops, the migration locks (those that stop reads are counted apart), and whether the baseline file was changed.

On x86-64 Linux it downloads a prebuilt static binary, which also runs on older distributions and Alpine, and stops if the checksum can't be verified. (In a container job the action needs `bash` and `curl`.) Other runners build it from source, which needs a Rust toolchain.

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
        with:
          fetch-depth: 2 # lets the report say if a pull request changed the baseline
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install -r requirements.txt

      - uses: rossbuckley/rowtrap@v1.5.0
        env:
          DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
        with:
          upstream: "127.0.0.1:5432"
          test-command: "pytest -q"
          license-key: ${{ secrets.ROWTRAP_LICENSE_KEY }} # private repositories only
```

</details>

### Django, or any app that reads `DB_HOST` / `DB_PORT`

If your settings don't use `DATABASE_URL`, pass the tap's port instead:

```yaml
- uses: rossbuckley/rowtrap@v1.5.0
  env:
    DB_HOST: "127.0.0.1"
  with:
    upstream: "127.0.0.1:5432"
    test-command: "DB_PORT=$ROWTRAP_PORT python manage.py test"
    license-key: ${{ secrets.ROWTRAP_LICENSE_KEY }} # private repositories only
```

If the port is written into your settings, use [this recipe](#the-test-database-port-is-hardcoded).

### Check your migrations

Give Rowtrap your migration command twice: once to build your base branch's schema, and once to check what your pull request adds to it.

```yaml
- uses: actions/checkout@v4
- uses: rossbuckley/rowtrap@v1.5.0
  env:
    DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/migration_check" # empty
  with:
    upstream: "127.0.0.1:5432"
    base-migrate-command: "alembic upgrade head"
    test-command: "alembic upgrade head"
    license-key: ${{ secrets.ROWTRAP_LICENSE_KEY }} # private repositories only
```

`base-migrate-command` runs first, in a temporary checkout of the base branch and without Rowtrap. Then `test-command` runs your branch's migrations behind the gate, so only the new ones are checked, against tables that your app already uses. For Django, use `python manage.py migrate` in both lines.

- **It needs an empty database,** not the one your tests use.
- **Only committed files are in that checkout.** Install dependencies in an earlier step. For tools that look for them next to the code, install them there too: `npm ci && npx prisma migrate deploy`.
- **The base** is the commit that GitHub merged your pull request with. In other workflows it is `main`, or the branch, tag or commit in `base-ref`; use `fetch-depth: 0` there.

If your database already has the old schema, leave `base-migrate-command` out and set `block-unsafe-ddl: "true"` instead.

**What it flags** on tables from before the run:

| Statement | Why | Instead |
|---|---|---|
| `CREATE INDEX`, `REINDEX` without `CONCURRENTLY` | writes wait for the whole build | `CONCURRENTLY`, outside a transaction |
| `DROP INDEX`, `DETACH PARTITION` without `CONCURRENTLY` | waits for every open transaction on the table, and everything else waits behind it | `CONCURRENTLY`, outside a transaction |
| `ADD … FOREIGN KEY`, `ADD … CHECK` without `NOT VALID` | every row is checked under the lock | `NOT VALID`, then `VALIDATE CONSTRAINT` later |
| `ALTER COLUMN … SET NOT NULL` | every row is checked, and reads wait too | `CHECK (col IS NOT NULL) NOT VALID`, `VALIDATE CONSTRAINT`, then `SET NOT NULL`, in three transactions |
| `ADD … UNIQUE`, `ADD … PRIMARY KEY` without `USING INDEX` | builds an index while reads wait too | `CREATE UNIQUE INDEX CONCURRENTLY`, then `ADD CONSTRAINT … USING INDEX` |
| `ADD COLUMN … REFERENCES` | locks both tables, and with a `DEFAULT` checks every row | add the column, then the foreign key as above |
| `ADD COLUMN` with a volatile `DEFAULT`, `serial` or identity | rewrites the table: each row gets its own value | add the column, then `SET DEFAULT`, then backfill in batches |
| `ALTER COLUMN … TYPE` | can rewrite the table | new column, backfill, switch over |
| `VACUUM FULL` | rewrites the table while reads wait too | plain `VACUUM` |

**A `lock_timeout` for every migration.** Even a quick `ALTER TABLE` has to wait for its lock, and everything that needs the table queues up behind it. Set `require-lock-timeout: "true"` to also fail on DDL that waits for a `SHARE` or stronger lock on an existing table while no `lock_timeout` is set. Rowtrap reads `SET`, `SET LOCAL`, `RESET` and the connection options (`PGOPTIONS`), and follows transactions and savepoints.

**Locks add up within a transaction.** By itself, `CREATE INDEX` blocks writes but not reads. After an `ALTER TABLE` in the same transaction, PostgreSQL still holds that statement's `ACCESS EXCLUSIVE` lock until `COMMIT`, so reads wait too while the index is built. The report then says so, and names the table, also if the index is on another one. It can't say for how long: Rowtrap sees the statements, not how many rows a table has. On an empty or small table, or with a partial index, a build can finish in milliseconds.

**New tables are exempt,** because no deployed code can be using them yet. Replay your full history on an empty database, and that is every table: nothing gets checked. If that happens, the log, the proof card and the JSON report warn you, and with `fail-on-all-exempt-ddl: "true"` the step exits `4`. A pull request that only adds new tables looks the same, so leave that off if you use `base-migrate-command`.

## Real-world recipes

### The test database port is hardcoded

For example, a Django `settings.py` with `"PORT": "5432"` that ignores `DATABASE_URL`. Leave the code alone. Start the test database on another port, for example with `docker run -p 5433:5432 …`, and let Rowtrap take the port your app expects:

```bash
rowtrap ci-gate --listen 127.0.0.1:5432 --upstream 127.0.0.1:5433 -- python manage.py test
```

If your tests still reach a database without going through Rowtrap, the gate exits `4` instead of passing. This is for the command line: the GitHub Action has no `listen` input.

### Check only the new migrations

In GitHub Actions, [`base-migrate-command`](#check-your-migrations) does this for you. Elsewhere, build the base branch's schema first, without Rowtrap, and then run your branch's migrations behind the gate. With Alembic, on an empty test database and with your work committed:

```bash
git checkout -q origin/main && alembic upgrade head && git checkout -q -
```

```bash
rowtrap ci-gate --block-unsafe-ddl -- alembic upgrade head
```

Now `alembic` runs only the migrations that `main` doesn't have, against tables your app already uses. Locks on them are found, including an `ALTER TABLE` and a `CREATE INDEX` in one transaction. For Django, use `python manage.py migrate` in both steps.

## Claude Code and Cursor

An optional hook runs your tests behind Rowtrap when the agent finishes a turn that changed database code. If a check fails:

1. The agent gets the findings: the SQL with its values hidden, the join key or lock, and how to fix it. In Claude Code the hook exits `2`. In Cursor it sends a follow-up message.
2. The agent changes the query or the migration.
3. The [Rowtrap skill](skills/rowtrap-gate/SKILL.md) tells it to run the gate again until it exits `0`, before you review the diff.

The hook can't trap the agent in a loop: it steps in once per turn in Claude Code, and at most 5 times in Cursor. It also refuses a baseline with uncommitted changes, so an agent can't quietly add its own N+1 to the list. Agent runs are free and need no licence key.

### Set up the hook

You need [`rowtrap`](#run-it-locally-or-in-other-ci), `git` and `jq` on your `PATH`. Then, in your project's root folder:

**1. Download [the script](scripts/agent-hook.sh):**

```bash
mkdir -p scripts && curl -fsSL https://raw.githubusercontent.com/rossbuckley/rowtrap/main/scripts/agent-hook.sh -o scripts/agent-hook.sh && chmod +x scripts/agent-hook.sh
```

**2. Tell your agent to run it.** Change `pytest -q` to your test command and `DATABASE_URL` to your test database. If the file already exists, merge this into it.

For Claude Code, `.claude/settings.json`:

```json
{
  "env": {
    "DATABASE_URL": "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
  },
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "\"$CLAUDE_PROJECT_DIR\"/scripts/agent-hook.sh pytest -q",
            "timeout": 600
          }
        ]
      }
    ]
  }
}
```

<details>
<summary>For Cursor, <code>.cursor/hooks.json</code></summary>

```json
{
  "version": 1,
  "hooks": {
    "stop": [
      {
        "command": "env DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/app_test scripts/agent-hook.sh pytest -q",
        "timeout": 600,
        "loop_limit": 5,
        "failClosed": true
      }
    ]
  }
}
```

If you use both tools in one project, add only the Claude Code file: Cursor reads it too.

</details>

The skill, Codex CLI, Gemini CLI and all settings: [docs/AGENTS.md](docs/AGENTS.md).

## What a failure looks like

These are unedited v1.4.0 reports. Values are hidden by default: strings show as `'?'` and numbers as `?`. Each of these builds exits `2`.

**N+1**, from [`lazy_n1_test.py`](tests/ci_gate_fixtures/lazy_n1_test.py), a test that passes while running 51 queries:

````markdown
## ❌ Rowtrap Gate: FAIL: N+1 policy violation

`python3 lazy_n1_test.py` | license: **community** | Rowtrap 1.4.0

| Policy | Limit | Observed | Result |
|---|---:|---:|:---:|
| `max-n1-chains` | 0 | 1 | **FAIL** |
| `max-unbounded-rows` | 1000 | none | pass |

**51 queries intercepted → 5 with Rowtrap** (46 eliminated, 10.20x collapse, 90.2% fewer backend round trips; ~92.0 ms saved at 2.0 ms RTT).

### Waste summary

**1 N+1 chain took 98.0% of all queries and 36.0% of the DB time.** 46 of these 50 queries are avoidable.

| Chain | Origin | Queries | DB Time | Share of Total |
|---|---|---:|---:|---|
| `orders.id -> order_items.order_id` | - | 50 | 2.6 ms | 36.0% of DB time, 98.0% of queries |
| **Whole run** | | 51 | 7.3 ms | |

_DB time is the round trip of each query, measured on the wire and added up over all connections._

### Detected N+1 waterfall chains

#### Chain 1: `orders.id -> order_items.order_id` — **violates policy**
50 child queries for one parent result → 4 with Rowtrap (3 batched) — **12.5x amplification**, 46 round trips eliminated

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
CREATE INDEX idx_t_ref ON rowtrap_gate_fixture.t (ref)
```
_Fix: Use CREATE INDEX CONCURRENTLY, outside a transaction._
````

### What the waste summary shows

For each N+1, the report gives its share of all queries and of the time spent waiting for PostgreSQL. The chain that costs the most time comes first. Rowtrap times each query on the wire, from sending it to PostgreSQL until the answer is complete, and sends no queries of its own to do so.

- **The numbers describe what Rowtrap saw:** your test run in `ci-gate`, or the observed traffic in `rowtrap audit`. Test databases are small and close by, so a share of a test run is not a share of production load, p99 latency or your RDS bill.
- **They change from run to run,** so they never affect the verdict and are never written to a baseline.
- **Origin is the call site,** if your SQL says so. Rowtrap reads [SQLCommenter](https://google.github.io/sqlcommenter/) and Marginalia comments, and plain ones like `/* app/views.py:42 */`. The report then shows the most common one for each N+1 and unbounded `SELECT`, for example `app/views.py:42 (/authors)`. Without comments, it shows `-`. Comments never change what is found, or a baseline.

The same results are written as JUnit XML, JSON and a self-contained HTML page. The file paths and exit code are also available as step outputs, including when the gate fails the build.

### Possible loops

An N+1 is only reported if Rowtrap saw where the keys came from: the rows of an earlier query. A loop over ids from a request, a file or a cache has no such query. Rowtrap lists it as a possible loop, with its call site if the SQL has one, **and the build still passes**, because a test that loads several records one by one looks the same.

A loop is listed when a query with a `WHERE` runs on one connection with at least 5 different values, with no pause over 1 second. A `ROLLBACK` or a schema change ends it, so lookups in separate tests are not added up. To fail the build on them, set `max-possible-loops: "0"`, or a number you can live with. Baselines don't cover them.

## Already have problems?

Write a baseline from your **whole** test suite with `--write-baseline`, commit it, and pass it to the action as `baseline` ([commands](#quick-start)). Needs v1.2.0 or later.

Every N+1 and unbounded `SELECT` that isn't in the file fails the build, even if you fixed another one in the same pull request. The report counts what was suppressed, and lists entries that didn't fire. If those are fixed, write the baseline again, so they can't come back unnoticed.

- **Test data doesn't matter.** An entry is the shape of a query, not how often it ran or how many rows it returned. If you change the query itself, it counts as new.
- **No values in the file.** It holds table and column names and SQL with every literal replaced by `?`: no comments, times or local paths. It is sorted, so diffs are easy to review. Check them like code: adding an entry silences a finding.
- **It can't fail quietly.** A missing, invalid or hand-edited baseline stops the build with exit code `4`, before your tests run.
- **A changed file is pointed out.** The proof card says if the baseline differs from the last commit or from the base branch, so that nobody adds an entry unnoticed. It never changes the verdict. On a pull request it needs `fetch-depth: 2` at checkout; without it, the card says that it could not compare.
- **Migration locks are never baselined.**

If an existing export legitimately returns many rows, you can raise `max-unbounded-rows`, or set it to `"0"` to turn that check off.

## How Rowtrap differs

Good free tools cover parts of this. They overlap with Rowtrap, and you can run them next to it.

| | Rowtrap | Static SQL linter: [Squawk](https://github.com/sbdchd/squawk) | N+1 wire proxy: [n1scan](https://github.com/alex00010/n1scan) |
|---|---|---|---|
| **Reads** | what your tests and migrations really send to PostgreSQL | SQL files, without a database or a test run | the queries your app sends, or PostgreSQL's logs |
| **Migration locks** | [12 kinds of statement](#check-your-migrations), from raw SQL or any migration tool (tested with Django, Alembic and Prisma) | its main job, with many more rules, for example for renames and drops | not checked |
| **Locks that add up in a transaction** | yes: says when a `CREATE INDEX` also blocks reads because of an earlier statement | no rule for it | not checked |
| **What counts as an N+1** | at least 3 lookups whose keys came out of an earlier query's rows, also across a connection pool. Loops without a known parent are [only listed](#possible-loops) | not checked | one query repeated at least 5 times in a burst with different values. It then looks for the parent in earlier rows, also across a pool |
| **Unbounded `SELECT`s** | yes, by the rows returned | not checked | not checked; it lists slow queries |
| **Baseline for old findings** | yes, for N+1s and `SELECT`s | not needed: you choose the files | yes |
| **Queries of its own** | none | none | a read-only `EXPLAIN` to suggest an index; can be turned off |
| **Only in that tool** | locks, N+1s and unbounded `SELECT`s in one run | checks in your editor, SQL formatting | index suggestions, reading server logs, CockroachDB and YugabyteDB |

This is what their documentation said on 25 December 2026 (Squawk 2.77.0, n1scan 0.9.0). If something is out of date, please open an issue.

## Tested on real suites

Seven unmodified open-source projects at their newest commit on 25 December 2026, run on **a build of Rowtrap 1.5.0** for macOS, with real PostgreSQL 17 and the default checks:

| Project | Stack | Tests that pass behind Rowtrap | Queries per run | N+1 chains reported |
|---|---|---:|---:|---|
| [Healthchecks](https://github.com/healthchecks/healthchecks) | Django, psycopg 3 | 1,806 of 1,806 | 56,181 | **0** in 8 of 8 runs |
| [listmonk](https://github.com/knadh/listmonk) browser tests | Go, `lib/pq` | 243 of 243 in 4 of 6 runs | about 33,500 | **0** in 6 of 6 runs |
| [Umami](https://github.com/umami-software/umami) API tests | Next.js, Prisma 7 | 278 of 279; the other also fails without Rowtrap | about 4,980 | **0** in 17 of 17 runs |
| [FastAPI template](https://github.com/fastapi/full-stack-fastapi-template) | FastAPI, SQLAlchemy, psycopg 3 | 58 of 58 | 576 | **0** in 4 of 4 runs |
| [Miniflux](https://github.com/miniflux/v2) integration tests | Go, `lib/pq` | 211 of 211 | about 12,450 | **1 or 2, all false:** its tests run in parallel on one database, [which looks like a loop](#limits). 0 with `-parallel 1` |
| [Wagtail](https://github.com/wagtail/wagtail) | Django, psycopg 3 | 8,037 of 8,037 | about 745,000 | **67 to 70** (69 on v1.4.3). The largest: one tag query for each image, and one for each document |
| [NetBox](https://github.com/netbox-community/netbox) | Django, psycopg 3 | 15,341 of 15,341 | about 821,000 | **871 to 884** (886 on v1.4.3). The largest: one query for the port at the end of each cable |

- **About 1.67 million queries for one run of each, and no wire errors.** With detailed logging on, no connection ended in a protocol error. Healthchecks, listmonk, Umami, FastAPI and Miniflux were also run over TLS, with the same findings.
- **We did not check every chain in Wagtail and NetBox by hand,** so we can't say how many are worth fixing. For projects like these, [start with a baseline](#already-have-problems).
- **Unbounded `SELECT`s:** 2 in NetBox, none in the others. One of the two asks for 1,000 rows by their ids, so it can't grow.
- "Tests that pass" includes the ones that a project skips or expects to fail. In the other two listmonk runs, one browser test timed out. Without Rowtrap, two did. These projects are not affiliated with Rowtrap.

A clean result means little if the gate can't fail, so [this repository's smoke test](.github/workflows/smoke.yml) checks that the published action still blocks an N+1, an unbounded `SELECT` and five unsafe migration statements.

## Limits

- **PostgreSQL only.**
- **N+1: the loop has to look up at least 3 different keys.** Three parent rows are not enough if they share a foreign key: 30 stories by the same author look up one key 30 times. With one or two different keys, Rowtrap reports nothing, although those queries can be avoidable too. Use test data whose rows point to different records.
- **N+1: very slow loops need a setting.** A loop is only recognised if the pause between its queries stays under 500 ms. If your tests do slower work on each row, raise `burst-gap-ms`.
- **N+1: loops spread over a connection pool are found from v1.2.0 on.** v1.1.2 and older track each connection separately, so they miss or undercount `Promise.all` over a Node pool, or goroutines in Go. Rowtrap now also matches queries across connections that use the same database and user, with stricter rules than on a single connection:
  - **The column has to name the parent table,** like `author_id` for `authors`. A role name like `owner_id` is matched across connections only if the keys are UUIDs, because small ids are the same in every table.
  - **No more than `burst-gap-ms` (500 ms) may pass** between the parent query and the first child query, or between two child queries.
  - **Each parent query has to return at least 3 different keys.** In a chain like post → author → profile, a level that fetches one row per query is found, but not the level below it.
  - **Parallel tests should not share a database.** If one test lists authors while others each look up a different author's books, that looks exactly like an N+1. Give each worker its own database, as `pytest-django` does with `-n`. Requests within one test can look the same: one lists books, and then at least 3 of their authors sign in.
  - **Re-reading a table by the column it was listed by is ignored,** for small ids and UUIDs alike: a query that lists users, then one `WHERE users.id = …` per user. Unrelated requests do the same when they check who is signed in. On a single connection it is still reported, as in v1.1.2. An app that re-reads the signed-in user can therefore still be flagged now and then, when its pool happens to reuse the connection that ran the list. Self-references such as `categories.id` → `categories.parent_id` use another column, so they follow the first rule above.
  - **Rowtrap remembers the last 256 parent results, up to 16 MiB,** across all connections, databases and users. When that is full, the oldest result is dropped first, even if its loop is still running. Under very heavy parallel load, an N+1 can then be missed or undercounted, without a warning.
  - **Rowtrap follows at most 4,096 candidate loops across connections** (16 groups of 256). When a group is full, the one that has been idle longest is dropped. On a single connection, it compares possible parents for up to 512 loops whose column doesn't name the parent, and starts over when that is full. Chains it has already found stay in the report.
- **N+1: the parent can be a guess if ids are small and the column doesn't name it.** For a column like `assigned_object_id`, Rowtrap picks the parent whose ids fit the loop best, and otherwise the most recent one. If two tables fit equally well, the reported parent can be the wrong one. The child query in the report is still right. (v1.1.2 always takes the most recent one.)
- **Possible loops: three fixed limits, all per connection.**
  - A query needs at least **5 different values** to be listed.
  - Rowtrap follows **256 different queries** at once. If one more arrives while all of them ran within the last second, it ends the 256 and starts over. Those with 5 values by then are still listed. A loop cut in two can be missed, or show a lower count.
  - It remembers **10,000 different values** for each loop, to limit memory. It keeps counting the queries after that, so the result doesn't change.
- **N+1: some query forms are not matched:** `IN (…)` or `= ANY(…)` with a single id, `SELECT EXISTS (…)`, SQL-level `PREPARE`/`EXECUTE`, and one `INSERT` per row.
- **N+1: loops that lock rows, write or commit on every pass are found from v1.4.0 on.** One form is still missed: if each pass writes something and then also reads a new list of 2 or more rows that doesn't belong to the loop, the loop ends there.
- **N+1: on a single connection, a `ROLLBACK` ends the loop,** as it does for [possible loops](#possible-loops), so that tests that roll back are not added up. `ROLLBACK TO SAVEPOINT` does the same. An N+1 is then only found if at least 3 different keys are looked up between two rollbacks, so a loop that rolls back on every pass is missed. Across connections, a `ROLLBACK` doesn't end the loop: it goes on until a pause longer than `burst-gap-ms` (500 ms).
- **Unbounded `SELECT`: your test data has to reach the threshold.** Rowtrap counts the rows a query really returned; it doesn't guess from the SQL. If your fixtures are small, lower `max-unbounded-rows`, for example to `"100"`. Any `LIMIT` counts as a bound, however large. Catalog queries, migration bookkeeping tables, `COPY` and cursors are ignored.
- **Migration locks: only [the statements in the table above](#check-your-migrations) are checked,** and only when they are sent as SQL. These also go through a whole table under a strong lock, and are not checked: `ADD COLUMN … CHECK (…)`, `ADD COLUMN … GENERATED ALWAYS AS (…) STORED`, `ATTACH PARTITION`, `EXCLUDE` constraints and `CLUSTER`. A default that calls your own function is not recognised as volatile. DDL inside a `DO` block or a function is not seen. New tables are recognised by schema and name. If the run itself creates a database, as Django's test runner does, only the connection that created a table knows that it is new, so changes from another connection or in a copied database are flagged too. A `search_path` set in the connection options is not seen. Rowtrap can't know how big your production table is, so it also flags changes that would be quick on a small one.
- **Migration locks: `SET NOT NULL` is only accepted if this run validated a constraint on the table first.** If you validated the `CHECK` in an earlier pull request, PostgreSQL skips the scan, but Rowtrap can't see that and still flags it. Run the migration with `PGOPTIONS="-c client_min_messages=debug1"`: PostgreSQL then says that the `CHECK` was enough, and Rowtrap listens.
- **Migration locks: a `lock_timeout` set for the role or database, or with `set_config()`, is not seen.** `TRUNCATE` and `LOCK TABLE` don't need one, because applications and tests use them too.
- **Migration locks: locks held by earlier statements are only added to `CREATE INDEX` findings.** Rowtrap reads them from `ALTER TABLE`, `DROP TABLE`, `DROP INDEX`, `TRUNCATE` and `LOCK TABLE`, and follows `COMMIT`, `ROLLBACK` and savepoints. It does not name tables that PostgreSQL locks along with the one in the statement, such as partitions or the other side of a dropped foreign key. If the client hides notices, `… IF EXISTS` on a missing table looks like a lock on it.
- **Query-heavy suites run slower.** The healthchecks suite (56,181 queries) took about 17% longer behind Rowtrap: 12.7 s instead of 10.8 s, the average of three runs each on an Apple M5 laptop.
- **Waste summary: some queries fit two N+1s.** The table then counts them in both, the headline once, and the report says so. It can tell for the first 4,096 different child queries of a run. The terminal lists the 5 most expensive chains and says how many more there are; the job summary and the JSON report list all of them.
- **Call sites depend on your comments.** Rowtrap shows only what they say, which can be a controller and route without a file or line. It reads nine keys (`action`, `application`, `controller`, `db_driver`, `file`, `framework`, `job`, `line`, `route`) and ignores the rest. A comment over 2,048 bytes is not read. Values are cut to 80 characters, and file paths to their last 120. For each finding, it remembers the first 64 different call sites and shows the most common of those.
- **TLS works, but not if your tests check the certificate.** With `sslmode=prefer` or `require`, your tests get an encrypted connection to Rowtrap, with a certificate that exists only in its memory. Rowtrap encrypts its own connection to PostgreSQL if the server offers that, and tells you when a server that should use TLS doesn't. With `verify-ca` and `verify-full`, clients refuse that certificate. So does node-postgres (also in Prisma 7), which checks even with `sslmode=require`. For those, use `sslmode=disable` for this step and `--upstream-tls=verify-full`, so that Rowtrap checks the server instead. [More about TLS](docs/PROXY.md#databases-that-require-tls)
- **Reports list at most 500 unbounded `SELECT`s and 500 migration statements.** If there are more, the report says so and gives the total.
- **Projected savings can shift by a query or two between runs** on a busy machine, so prefer `max-n1-chains` over exact query budgets.

## Configuration

| Action input | CLI flag | Default | Purpose |
|---|---|---|---|
| `upstream` | `--upstream` | required (CLI: [found for you](#run-it-locally-or-in-other-ci)) | PostgreSQL `host:port` your tests normally use |
| `test-command` | after `--` | required | command to run behind the tap |
| `max-n1-chains` | `--max-n1-chains` | `0` | N+1 chains allowed |
| `max-unbounded-rows` | `--max-unbounded-rows` | `1000` | fail when a `SELECT` without `LIMIT` or `FETCH FIRST` returns at least this many rows; `0` turns the check off |
| `baseline` | `--baseline` | none | file of known N+1s and unbounded `SELECT`s that don't fail the build ([how](#already-have-problems)); from v1.2.0 |
| — | `--write-baseline` | — | write that file from this run, and pass if the tests passed; from v1.2.0 |
| `max-possible-loops` | `--max-possible-loops` | list only | fail when there are more [possible loops](#possible-loops) than this; from v1.4.0 |
| `block-unsafe-ddl` | `--block-unsafe-ddl` | `false` | fail on [migration statements that take dangerous locks](#check-your-migrations) |
| `base-migrate-command` | — | none | build the base branch's schema first, without Rowtrap, and turn on `block-unsafe-ddl` |
| `base-ref` | — | the pull request's base, else `main` | branch, tag or commit for `base-migrate-command` |
| `require-lock-timeout` | `--require-lock-timeout` | `false` | with `block-unsafe-ddl`: also fail on DDL that waits for a lock while no `lock_timeout` is set |
| `fail-on-all-exempt-ddl` | `--fail-on-all-exempt-ddl` | `false` | with `block-unsafe-ddl`: exit `4` if only tables created in the same run were changed |
| `max-eliminated-queries` | `--max-eliminated-queries` | unlimited | redundant queries allowed |
| `max-amplification` | `--max-amplification` | unlimited | child queries issued ÷ child queries needed, per chain |
| `burst-gap-ms` | `--burst-gap-ms` | `500` | longest pause, in milliseconds, between two queries of the same loop |
| `allow-zero-queries` | `--allow-zero-queries` | `false` | pass even when no query went through the tap |
| — | `--show-sql-literals` | off | show real values in reported SQL, for local debugging; deliberately not an action input |
| `license-key` | `--license-key` | — | required on private repositories |
| `report-dir` | `--markdown-out`, `--junit-out`, `--json-out`, `--html-out` | `$RUNNER_TEMP/rowtrap-n1` | where reports are written |

Your test command also receives `ROWTRAP_HOST`, `ROWTRAP_PORT` and `ROWTRAP_ADDR`. Set `DATABASE_URL` in `env:` as shown above. Setting it inside `test-command` would bypass the tap.

**If the gate exits `4` with `0 queries intercepted`,** your tests passed but never went through the tap, so nothing was checked. Set `DATABASE_URL` in `env:`, or pass `DB_PORT=$ROWTRAP_PORT` as in the Django example. For a suite that really runs no queries, set `allow-zero-queries: "true"`.

| Exit code | Meaning |
|---|---|
| `0` | tests passed, policy passed |
| `2` | tests passed, but a check failed: N+1, unbounded `SELECT` or migration lock |
| `3` | licence error |
| `4` | nothing was checked: no queries went through the tap, the baseline file is missing or invalid, it is unclear which server to use, `base-migrate-command` failed, only new tables were changed (with `fail-on-all-exempt-ddl`), or an internal error |
| other | your test command failed; its own exit code is kept |

## Run it locally or in other CI

Local runs are free and need no key. On a Mac with Apple Silicon:

```bash
sudo mkdir -p /usr/local/bin && curl -fsSL https://github.com/rossbuckley/rowtrap/releases/download/v1.5.0/rowtrap-macos-arm64.tar.gz | sudo tar -xz -C /usr/local/bin
```

On x86-64 Linux, download the static binary from [Releases](https://github.com/rossbuckley/rowtrap/releases/latest). Anywhere else, including Intel Macs, build it (needs Rust, a C toolchain and cmake):

```bash
cargo install --locked --git https://github.com/rossbuckley/rowtrap --tag v1.5.0 rowtrap-cli
```

Then run your tests behind it:

```bash
rowtrap ci-gate --upstream 127.0.0.1:5432 --html-out n1-report.html -- pytest -q
```

Without `--upstream`, Rowtrap uses the server in `DATABASE_URL`, then `PGHOST` and `PGPORT`, and `127.0.0.1:5432` only if none of them is set. The first lines of the output say which one it took. If `DATABASE_URL` names a Unix socket, several servers or none, or disagrees with `PGHOST` or `PGPORT`, Rowtrap stops before your tests start and asks for `--upstream`.

### Coming from STRIDE

Same tool, new name. These keep working: licence keys (they still start with `stride1.`), baseline files, the variables `STRIDE_LICENSE_KEY`, `STRIDE_PORT`, `STRIDE_HOST` and `STRIDE_ADDR`, the agent hook's `STRIDE_*` settings and its `.stride-baseline.json`, and the action input `stride-bin`.

**The upgrade can show new findings.** v1.4.0 also finds loops that lock rows, write or commit on every pass. If you use a baseline, write it again once.

These you have to change:

- **The action:** `uses: rossbuckley/rowtrap@v1.5.0`. GitHub does not redirect actions of a renamed repository, so `rossbuckley/stride@…` stops working.
- **The command:** `rowtrap` instead of `stride`.
- **The agent hook and skill:** [install them again](docs/AGENTS.md). The old ones call `stride`.
- **Steps that upload reports:** the default folder is now `$RUNNER_TEMP/rowtrap-n1`. The step outputs (`markdown`, `junit`, `json`, `html`) always have the right path.
- **Scripts that read the JSON report:** `stride_version` is now `rowtrap_version`, `projected_stride_queries` is `projected_queries`, and `stride_listen` is `listen`. JUnit class names start with `rowtrap.`.

## Pricing

**Free:** local runs, Claude Code and Cursor agent runs, and public repositories. You get the full gate and full reports, with no licence key.

**Private repositories in CI: $499/org/year** (+ applicable tax; one-time annual payment, no auto-renewal; Stripe checkout billed by Crucible Governance). One flat price covers unlimited private repositories and people. [Buy with Stripe](https://buy.stripe.com/aFaeVfdho1sI8Z7bQo3ks00). You get an offline Ed25519 licence key by email, an automatic PDF invoice from Stripe, and support by email at ross.buckley@icloud.com: best effort, no SLA.

Keys usually arrive within a few hours (24 hours at most). **Try it first:** email ross.buckley@icloud.com for a free 14-day evaluation key for your private repos. If you buy and Rowtrap doesn't work on your stack, you get a full refund within 14 days.

Your CI licence key starts with `stride1.` Save it as a repository secret named `ROWTRAP_LICENSE_KEY` and pass it as `license-key`. It is verified offline, inside the binary, against an embedded Ed25519 public key that can't be overridden at runtime. There is no licence server. [Why pay, if the code is Apache-2.0?](docs/FAQ.md#why-pay-499-if-the-code-is-apache-20-and-there-is-no-licence-server) Rowtrap removes the key from your test command's environment, though other processes on the same runner could still read it ([details](SECURITY.md#licence-key)).

**Ask your manager to expense it** (copy and paste for Slack):
> Can I expense $499/year for Rowtrap? It fails builds on Postgres problems that pass tests and review, then hurt prod: N+1 queries, unbounded SELECTs and migrations that lock live tables.
> One flat price covers every private repo in our organisation, with an invoice from Stripe. It runs entirely in our own CI and makes no outbound requests: https://buy.stripe.com/aFaeVfdho1sI8Z7bQo3ks00
> It's free on public repos and locally, so we can try it first.

## Security

Rowtrap runs inside your own runner, makes no outbound requests, and hides the values in the SQL it reports. GitHub itself stores your job logs and the job summary, and on a public repository anyone can read them, including table and column names. [SECURITY.md](SECURITY.md) covers this and what Rowtrap doesn't protect against.

To check that a downloaded release was built by this repository's public workflow:

```bash
gh attestation verify rowtrap-linux-x86_64.tar.gz --repo rossbuckley/rowtrap
gh attestation verify rowtrap-macos-arm64.tar.gz --repo rossbuckley/rowtrap
```

## Also in this repo

The same binary includes two other commands that can sit in front of a live database, but only if you deploy them there yourself. `ci-gate` never rewrites a query. Both are open source and never ask for a licence; architecture, benchmarks and supported drivers are in [docs/PROXY.md](docs/PROXY.md).

- `rowtrap proxy` collapses N+1s at runtime, with no application code changes. A **commercial production sidecar** is in early access at **$249/month per cluster**: fail-open guardrails and commercial support. Email ross.buckley@icloud.com to join.
- `rowtrap audit` forwards every query unchanged, and reports the N+1s in the traffic it sees, with a waste summary and projected savings. Like `ci-gate`, it follows loops across a connection pool, and says which savings need a code fix because the proxy can't make them. [What to know on live traffic](docs/PROXY.md#rowtrap-audit-and-the-executive-report).

The `pgwire` v3 engine, written in Rust, is also available for commercial OEM licensing.

## License

Apache License 2.0 for everything in this repository, licence check included. See [LICENSE](LICENSE).
