# STRIDE N+1 Gate

[![smoke](https://github.com/rossbuckley/stride/actions/workflows/smoke.yml/badge.svg?branch=main)](https://github.com/rossbuckley/stride/actions/workflows/smoke.yml)

![STRIDE terminal demo](stride-terminal.gif)

**Your ORM — or an AI-generated PR — is quietly turning one page into hundreds of database round trips. STRIDE fails the build when your tests show it.**

An N+1 is the classic silent regression: one query loads 50 orders, then your code fires one more query per order for its items. The tests pass and the page works, but production pays for 51 round trips instead of 2. Code review rarely catches it, because the diff looks innocent: a lazy-loaded relation, or a missing `selectinload` / `includes` / `Preload`.

STRIDE runs your existing test suite behind a passive PostgreSQL tap. It watches the real queries, finds the loops, and fails the build with the exact parent SQL, child SQL and join key. There is no ORM plugin and nothing to change in your code.

[Quick start](#quick-start) · [Example failure](#what-a-failure-looks-like) · [Tested on real suites](#tested-on-real-suites) · [Limits](#limits) · [Pricing](#pricing) · [Security](SECURITY.md)

## Quick start

Replace your test step with this:

```yaml
- uses: rossbuckley/stride@v1.0.3
  env:
    DATABASE_URL: "postgresql://postgres:postgres@127.0.0.1:5432/app_test"
  with:
    upstream: "127.0.0.1:5432"
    test-command: "pytest -q"
    license-key: ${{ secrets.STRIDE_LICENSE_KEY }} # private repositories only
```

STRIDE points `DATABASE_URL` at the tap, runs your tests, and adds the report to the job summary. On Linux x86-64 runners it downloads a prebuilt, checksummed binary. Other runners build it from source, which needs a Rust toolchain.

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

      - uses: rossbuckley/stride@v1.0.3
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
- uses: rossbuckley/stride@v1.0.3
  env:
    DB_HOST: "127.0.0.1"
  with:
    upstream: "127.0.0.1:5432"
    test-command: "DB_PORT=$STRIDE_PORT python manage.py test"
    license-key: ${{ secrets.STRIDE_LICENSE_KEY }} # private repositories only
```

## What a failure looks like

This is the unedited report from v1.0.3 for [`lazy_n1_test.py`](tests/ci_gate_fixtures/lazy_n1_test.py), a test that passes while running 51 queries. The build exits `2`.

````markdown
## ❌ STRIDE N+1 Gate: FAIL: N+1 policy violation

`python3 lazy_n1_test.py` | license: **community** | STRIDE 1.0.3

| Policy | Limit | Observed | Result |
|---|---:|---:|:---:|
| `max-n1-chains` | 0 | 1 | **FAIL** |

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
LIMIT 50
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

The same result is written as JUnit XML, JSON and a self-contained HTML page. The file paths and exit code are also available as step outputs, including when the gate fails the build.

## Already have N+1s?

STRIDE enforces a ceiling. It doesn't compare your branch with `main`. If your suite has 12 chains today, start there so the build is green, then lower the number as you fix them:

```yaml
max-n1-chains: "12" # then 11, 10, … 0
```

Because it is a count, fixing one chain and adding another keeps the build green until you lower the ceiling. At `0`, the default, every detected chain fails the build.

## Tested on real suites

We ran v1.0.3 against two open-source projects, unmodified and then with N+1s planted in their code:

| Project | Stack | Tests passing behind STRIDE | False positives | Planted N+1s caught |
|---|---|---:|---:|---:|
| [healthchecks](https://github.com/healthchecks/healthchecks) | Django, psycopg 3 | 1,806 of 1,806 | 0 | 2 of 2 |
| [full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) | FastAPI, SQLModel / SQLAlchemy, psycopg 3 | 58 of 58 | 0 | 1 of 1 |

No test broke and there were no wire errors. The planted N+1s were a role-named foreign key (`api_check.id -> api_ping.owner_id`), the same lookup below a `UNION` parent query, and a lazy many-to-one (`item.owner_id -> user.id`). For two of the three we also added a few rows to the test data, to reach the 3-row minimum below. These projects are not affiliated with STRIDE.

## Limits

- **PostgreSQL only.**
- **Your tests have to exercise the loop with at least 3 different parent rows.** With one or two rows, batching saves nothing, so STRIDE reports nothing.
- **Very slow loops need a setting.** A loop is only recognised if the pause between its queries stays under 500 ms. If your tests do slower work on each row, raise `burst-gap-ms`.
- **Loops that also write are missed.** A write on the same connection between the reads resets detection, because those reads can't safely be batched.
- **Large, query-heavy suites run slower.** The healthchecks suite (about 56,000 queries) took roughly 45% longer behind STRIDE, measured on v1.0.1 on a laptop. The FastAPI suite showed no measurable change.
- **Projected savings can shift by a query or two between runs** on a busy machine, so prefer `max-n1-chains` over exact query budgets.

## Configuration

| Action input | CLI flag | Default | Purpose |
|---|---|---|---|
| `upstream` | `--upstream` | required (CLI: `127.0.0.1:5432`) | PostgreSQL `host:port` your tests normally use |
| `test-command` | after `--` | required | command to run behind the tap |
| `max-n1-chains` | `--max-n1-chains` | `0` | N+1 chains allowed |
| `max-eliminated-queries` | `--max-eliminated-queries` | unlimited | redundant queries allowed |
| `max-amplification` | `--max-amplification` | unlimited | child queries issued ÷ child queries needed, per chain |
| `burst-gap-ms` | `--burst-gap-ms` | `500` | longest pause, in milliseconds, between two queries of the same loop |
| `allow-zero-queries` | `--allow-zero-queries` | `false` | pass even when no query went through the tap |
| `license-key` | `--license-key` | — | required on private repositories |
| `report-dir` | `--markdown-out`, `--junit-out`, `--json-out`, `--html-out` | `$RUNNER_TEMP/stride-n1` | where reports are written |

Your test command also receives `STRIDE_HOST`, `STRIDE_PORT` and `STRIDE_ADDR`. Set `DATABASE_URL` in `env:` as shown above. Setting it inside `test-command` would bypass the tap.

**If the gate exits `4` with `0 queries intercepted`,** your tests passed but never went through the tap, so nothing was checked. Set `DATABASE_URL` in `env:`, or pass `DB_PORT=$STRIDE_PORT` as in the Django example. For a suite that really runs no queries, set `allow-zero-queries: "true"`.

| Exit code | Meaning |
|---|---|
| `0` | tests passed, policy passed |
| `2` | tests passed, N+1 policy violated |
| `3` | licence error |
| `4` | nothing was checked: no queries went through the tap, or an internal error |
| other | your test command failed; its own exit code is kept |

## Run it locally or in other CI

Local runs are free and need no key. Download the Linux binary from [Releases](https://github.com/rossbuckley/stride/releases/latest), or build it (Rust, a C toolchain and cmake):

```bash
cargo install --locked --git https://github.com/rossbuckley/stride --tag v1.0.3 stride-cli
```

```bash
stride ci-gate --upstream 127.0.0.1:5432 --html-out n1-report.html -- pytest -q
```

## Pricing

- **Free** for local runs and public repositories, with the full gate and full reports.
- **£99 per team per year** for private repositories. One flat price, no per-seat maths: [buy on Gumroad](https://buckleyross.gumroad.com/l/stride-ci-gate).
- Your licence key is emailed within 24 hours of purchase. Gumroad's own keys are not used; yours starts with `stride1.`
- Support is by email at ross.buckley@icloud.com: best effort, **no SLA**. This is a small, sharp tool, priced like one.

Save the key as a repository secret named `STRIDE_LICENSE_KEY` and pass it as `license-key`. It is verified offline, inside the binary, against an embedded Ed25519 public key that can't be overridden at runtime. There is no licence server. STRIDE removes the key from your test command's environment.

**Ask your manager to expense it** (copy and paste for Slack):
> Can I expense £99/year for STRIDE ci-gate? It fails builds when our tests show a Postgres N+1, the ORM/AI-generated kind that passes tests and review, then hammers prod.
> One flat team price, and it runs entirely in our own CI, so no queries or schemas leave it: https://buckleyross.gumroad.com/l/stride-ci-gate
> It's free on public repos and locally, so we can try it first.

## Security

STRIDE runs inside your own runner. It has no telemetry and never phones home, and your queries don't leave the machine. See [SECURITY.md](SECURITY.md).

## Also in this repo

The same binary includes `stride proxy`, which collapses N+1s at runtime, and `stride audit`, which reports what that would save. Both are open source and never ask for a licence. Architecture, benchmarks and supported drivers are in [docs/PROXY.md](docs/PROXY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE).
