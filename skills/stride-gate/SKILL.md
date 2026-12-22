---
name: stride-gate
description: Checks Postgres safety after code changes by running the project's tests or migrations behind `stride ci-gate`, then fixing what it reports. Use after editing ORM models, SQL queries, API endpoints, GraphQL resolvers or Postgres migrations, and before saying that work is done. Catches N+1 queries, unbounded SELECTs and migrations that lock live tables.
license: Apache-2.0
compatibility: Needs the stride CLI (v1.1.1 or later), jq, and a local PostgreSQL that the tests can use.
---

# STRIDE gate

A test can pass while the page behind it runs 300 queries. STRIDE watches the real queries your tests send and fails if they would hurt production. Local runs are free and need no licence key.

## 1. Run

Find the project's real test command and the PostgreSQL `host:port` it uses. Then:

```bash
rm -f /tmp/stride-agent/report.json
stride ci-gate --upstream 127.0.0.1:5432 --json-out /tmp/stride-agent/report.json -- pytest -q
echo "exit $?"
```

- Prefer the tests that cover what you changed. They must load at least 3 parent rows, or an N+1 cannot show up.
- For a migration, add `--block-unsafe-ddl` and run the migration command instead of the tests. Start from a database that already has the old schema.
- If `STRIDE_BASELINE` is set, or the repository root has a `.stride-baseline.json`, add `--baseline <path>` with that file. It lists known problems, so STRIDE fails only on new ones. This needs stride v1.2.0 or later.
- If `stride` is missing, stop and tell the user: https://github.com/rossbuckley/stride#run-it-locally-or-in-other-ci

## 2. Read the result

The exit code can also be the test command's own, so check both numbers:

```bash
jq '{exit_code, test_exit_code, tap_bypassed, verdict}' /tmp/stride-agent/report.json
```

| `exit_code` | `test_exit_code` | Meaning | Do this |
|---|---|---|---|
| `0` | `0` | Clean | Continue |
| `2` | `0` | A check failed | Go to step 3 |
| `4` | `0` | `tap_bypassed` is `true`: no query reached STRIDE | **Not a pass.** Fix the connection, below |
| any | not `0` | The tests themselves failed | Fix the tests, then run again |
| no report file | | STRIDE could not run | Read its error message. Not a pass |

**Fixing the connection.** STRIDE rewrites `DATABASE_URL` if it is set in the environment. Export it before the command, not inside it. If the app reads `DB_PORT` instead, pass STRIDE's port:

```bash
stride ci-gate --upstream 127.0.0.1:5432 --json-out /tmp/stride-agent/report.json -- sh -c 'DB_PORT=$STRIDE_PORT python manage.py test'
```

## 3. Fix the cause

```bash
jq '{chains: [.audit.chains[] | select(.baselined | not) | {join_key, parent_sql, child_sql_example, observed_child_queries}],
     unbounded: [.safety.unbounded_selects[] | {sql, max_rows}],
     ddl: [.safety.unsafe_ddl[] | {sql, lock_risk, fix}]}' /tmp/stride-agent/report.json
```

Values in the SQL are hidden (`'?'` and `?`). Search the code for the table and column names.

**`.audit.chains[]`: N+1.** `parent_sql` ran once, then `child_sql_example` ran `observed_child_queries` times. `join_key` names the relation. Load it in one go:
- Django: `select_related` or `prefetch_related`
- SQLAlchemy: `selectinload` or `joinedload`
- Rails: `includes`
- Prisma: `include`
- GORM: `Preload`
- GraphQL resolvers: a DataLoader
- Raw SQL: a join, or `WHERE fk = ANY($1)`

**`.safety.unbounded_selects[]`: no `LIMIT`.** `sql` returned `max_rows` rows. Add a `LIMIT` with pagination, or stream with a cursor.

**`.safety.unsafe_ddl[]`: dangerous lock.** `sql` is the statement, `lock_risk` says what it blocks, and `fix` says what to do:
- Indexes: `CREATE INDEX CONCURRENTLY` or `DROP INDEX CONCURRENTLY`, outside a transaction
- `FOREIGN KEY` and `CHECK`: add with `NOT VALID`, then `VALIDATE CONSTRAINT` in a later transaction
- Column type changes: add a new column, backfill it, then switch over

## 4. Repeat until clean

Run step 1 again until `exit_code` and `test_exit_code` are both `0`.

**Don't make it pass by hiding the problem.** Unless the user agrees, don't raise `--max-n1-chains` or `--max-unbounded-rows`, don't add `--allow-zero-queries`, and don't delete tests or shrink their data. If a finding looks intended, such as a full export, ask the user.

**Never edit the baseline file, and never run `--write-baseline`, to clear a failure.** Only the user decides which problems are known. If STRIDE says that a baseline entry did not fire, tell the user instead of updating the file.

When you finish, tell the user what STRIDE found, what you changed, and the final exit code.
