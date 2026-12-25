#!/usr/bin/env python3
"""Tests which statements `rowtrap ci-gate --block-unsafe-ddl` flags, against a real PostgreSQL.

    python tests/ci_gate_ddl_test.py

Every statement runs twice. Once directly, where the server says what it did: which locks it took,
and whether it read, rewrote or indexed a whole table. Once behind the gate, whose report has to
agree. The same goes for `--require-lock-timeout` and what `SHOW lock_timeout` says.

Uses the database from setup_pg.sh (PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE; never
DATABASE_URL), and ROWTRAP_BIN or target/release/rowtrap. It only touches its own schemas and leaves
nothing behind."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, NamedTuple

import psycopg

ROOT = Path(__file__).resolve().parent.parent
ROWTRAP = os.environ.get("ROWTRAP_BIN", str(ROOT / "target/release/rowtrap"))
UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
DIRECT = f"postgresql://{os.environ.get('PGUSER', 'postgres')}@{UPSTREAM}/{os.environ.get('PGDATABASE', 'rowtrap')}"
PREFIX = "rowtrap_ddl_test"
SETUP = """
CREATE TABLE r (id int PRIMARY KEY);
INSERT INTO r VALUES (1);
CREATE TABLE t (id int NOT NULL, a int NOT NULL, b int, c int, v varchar(10));
ALTER TABLE t ADD CONSTRAINT proven CHECK (c IS NOT NULL) NOT VALID;
INSERT INTO t SELECT g, 1, g, g, 'x' FROM generate_series(1, 500) g;
CREATE INDEX t_b ON t (b);
CREATE UNIQUE INDEX t_id ON t (id);
CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();
CREATE TABLE p (id int) PARTITION BY RANGE (id);
CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (1) TO (10);
CREATE TABLE p2 (id int);
"""
# What the server logs when it goes through every row of a table.
WORK = ("rewriting table", "verifying table", "building index", "validating foreign key constraint")
# The modes that make at least every write to the table wait.
STRONG = {"ShareLock", "ShareRowExclusiveLock", "ExclusiveLock", "AccessExclusiveLock"}
TIMEOUT = "ddl-without-lock-timeout"

INDEX = "create-index-without-concurrently"
UNIQUE = "unique-or-primary-key-without-using-index"
COLUMN_FK = "add-column-with-foreign-key"
VOLATILE = "add-column-with-volatile-default"
NOT_NULL = "set-not-null"
REINDEX = "reindex-without-concurrently"
DETACH = "detach-partition-without-concurrently"
# These are flagged for the lock alone: `ADD COLUMN ... REFERENCES` only reads the table if there is a
# default, and the others wait behind every open transaction that has used the table.
LOCK_ONLY = {COLUMN_FK, DETACH, "drop-index-without-concurrently"}


class Case(NamedTuple):
    sql: str
    rules: set[str]
    before: tuple[str, ...] = ()
    # Cannot run in a transaction block.
    alone: bool = False


CASES = [
    # What the gate has always flagged.
    Case("CREATE INDEX i ON t (a)", {INDEX}),
    Case("DROP INDEX t_b", {"drop-index-without-concurrently"}),
    Case("ALTER TABLE t ADD FOREIGN KEY (a) REFERENCES r", {"foreign-key-without-not-valid"}),
    Case("ALTER TABLE t ADD CHECK (a > 0)", {"check-without-not-valid"}),
    Case("ALTER TABLE t ALTER b TYPE bigint", {"alter-column-type"}),
    # SET NOT NULL
    Case("ALTER TABLE t ALTER COLUMN b SET NOT NULL", {NOT_NULL}),
    Case("ALTER TABLE t ALTER c SET NOT NULL", set(), ("ALTER TABLE t VALIDATE CONSTRAINT proven",)),
    Case(
        "ALTER TABLE t ALTER b SET NOT NULL",
        set(),
        ("ALTER TABLE t ADD CHECK (b IS NOT NULL AND a > 0) NOT VALID", "ALTER TABLE t VALIDATE CONSTRAINT t_check"),
    ),
    # UNIQUE and PRIMARY KEY
    Case("ALTER TABLE t ADD CONSTRAINT u UNIQUE (b)", {UNIQUE}),
    Case("ALTER TABLE t ADD PRIMARY KEY (id) USING INDEX TABLESPACE pg_default", {UNIQUE}),
    Case("ALTER TABLE t ADD COLUMN n int UNIQUE", {UNIQUE}),
    Case("ALTER TABLE t ADD CONSTRAINT u UNIQUE USING INDEX t_id", set()),
    Case("ALTER TABLE t ADD CONSTRAINT k PRIMARY KEY USING INDEX t_id", set()),
    # ADD COLUMN ... REFERENCES
    Case("ALTER TABLE t ADD COLUMN n int REFERENCES r", {COLUMN_FK}),
    Case("ALTER TABLE t ADD COLUMN n int DEFAULT 1 REFERENCES r", {COLUMN_FK}),
    Case("ALTER TABLE t ADD CONSTRAINT k FOREIGN KEY (a) REFERENCES r NOT VALID", set()),
    # ADD COLUMN ... DEFAULT
    *(
        Case(f"ALTER TABLE t ADD COLUMN n {definition}", {VOLATILE})
        for definition in (
            "float DEFAULT random()",
            "timestamptz DEFAULT clock_timestamp()",
            "text NOT NULL DEFAULT timeofday()",
            "uuid DEFAULT gen_random_uuid()",
            "float DEFAULT (1 + pg_catalog.random() * 2) NOT NULL",
            "bigserial",
            "int GENERATED ALWAYS AS IDENTITY",
        )
    ),
    *(
        Case(f"ALTER TABLE t ADD COLUMN n {definition}", set())
        for definition in (
            "int",
            "int NOT NULL DEFAULT 0",
            "timestamptz DEFAULT now()",
            "timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP",
            "text DEFAULT 'random()'",
        )
    ),
    Case("ALTER TABLE t ALTER b SET DEFAULT random()", set()),
    Case("ALTER TABLE t ADD COLUMN IF NOT EXISTS b serial", set()),
    # REINDEX and VACUUM FULL
    Case("REINDEX TABLE t", {REINDEX}),
    Case("REINDEX (VERBOSE) INDEX t_b", {REINDEX}),
    Case("REINDEX SCHEMA {schema}", {REINDEX}, alone=True),
    Case("REINDEX TABLE CONCURRENTLY t", set(), alone=True),
    Case("REINDEX (CONCURRENTLY) INDEX t_b", set(), alone=True),
    Case("VACUUM FULL t", {"vacuum-full"}, alone=True),
    Case("VACUUM (FULL, ANALYZE) t", {"vacuum-full"}, alone=True),
    Case("VACUUM (FULL off) t", set(), alone=True),
    # DETACH PARTITION
    Case("ALTER TABLE p DETACH PARTITION p1", {DETACH}),
    Case("ALTER TABLE p DETACH PARTITION p1 CONCURRENTLY", set(), alone=True),
    # Not a rule of its own, but it may need a lock_timeout.
    Case("ALTER TABLE t VALIDATE CONSTRAINT proven", set()),
    Case("ALTER TABLE t DROP COLUMN b", set()),
    Case("ALTER TABLE t RENAME TO t2", set()),
    Case("ALTER TABLE t SET (fillfactor = 80)", set()),
    Case("ALTER TABLE t DISABLE TRIGGER g", set()),
    Case("ALTER INDEX t_b RENAME TO t_b2", set()),
    Case("ALTER TABLE IF EXISTS nope ALTER a SET NOT NULL", set()),
    Case("DROP INDEX IF EXISTS nope", set()),
    Case("DROP INDEX IF EXISTS nope, nope2", set()),
    Case("DROP TABLE t", set()),
    Case("DROP TABLE IF EXISTS nope", set()),
    Case("DROP INDEX CONCURRENTLY t_b", set(), alone=True),
    Case("CREATE INDEX CONCURRENTLY i ON t (a)", set(), alone=True),
    Case("CREATE TRIGGER g2 AFTER UPDATE OF a ON t FOR EACH ROW EXECUTE FUNCTION f()", set()),
    Case("DROP TRIGGER g ON t", set()),
    Case("CREATE POLICY y ON t", set()),
    Case("CREATE RULE y AS ON DELETE TO t DO NOTHING", set()),
    Case("CREATE TABLE n (id int, r int REFERENCES r)", set()),
    Case("CREATE TABLE n (id int PRIMARY KEY, up int REFERENCES n)", set()),
    Case("CREATE TABLE n PARTITION OF p FOR VALUES FROM (30) TO (40)", set()),
    Case("CREATE VIEW n AS SELECT * FROM t", set()),
    Case("COMMENT ON TABLE t IS 'x'", set()),
]
# These go through a table under a strong lock too, and no rule covers them. The README says so.
GAPS = [
    Case("ALTER TABLE p ATTACH PARTITION p2 FOR VALUES FROM (10) TO (20)", set()),
    Case("ALTER TABLE t ADD COLUMN n int CHECK (n > 0)", set()),
    Case("ALTER TABLE t ADD COLUMN n int GENERATED ALWAYS AS (a + 1) STORED", set()),
    Case("CLUSTER t USING t_b", set()),
]
POSTGRES_18 = [
    Case("ALTER TABLE t ADD CONSTRAINT n NOT NULL b", {NOT_NULL}),
    Case("ALTER TABLE t ADD CONSTRAINT n NOT NULL b NOT VALID", set()),
    Case("ALTER TABLE t ADD COLUMN n uuid DEFAULT uuidv7()", {VOLATILE}),
    Case("ALTER TABLE t ADD COLUMN n uuid DEFAULT uuidv4()", {VOLATILE}),
    Case(
        "ALTER TABLE t ALTER b SET NOT NULL",
        set(),
        ("ALTER TABLE t ADD CHECK (b IS NOT NULL) NOT VALID", "ALTER TABLE t VALIDATE CONSTRAINT t_b_check"),
    ),
]
SET, LOCAL = "SET lock_timeout = '5s'", "SET LOCAL lock_timeout = '5s'"
# The statements before an `ALTER TABLE`. The server is asked for the lock_timeout just before it.
TIMEOUTS = [
    [],
    [SET],
    ["SET lock_timeout TO 5000"],
    ["SET SESSION lock_timeout = '0'"],
    ["SET lock_timeout = '0ms'"],
    [SET, "RESET lock_timeout"],
    [SET, "RESET ALL"],
    [SET, "DISCARD ALL"],
    [SET, "SET lock_timeout TO DEFAULT"],
    [LOCAL],
    ["BEGIN", LOCAL],
    ["BEGIN", LOCAL, "COMMIT"],
    ["BEGIN", LOCAL, "COMMIT", "BEGIN"],
    ["BEGIN", SET, "COMMIT"],
    ["BEGIN", SET, "ROLLBACK"],
    ["BEGIN", LOCAL, "SET lock_timeout = 0"],
    ["BEGIN", SET, "SET LOCAL lock_timeout = 0", "COMMIT"],
    ["BEGIN", "SAVEPOINT s", LOCAL, "ROLLBACK TO SAVEPOINT s"],
    ["BEGIN", "SAVEPOINT s", LOCAL, "RELEASE SAVEPOINT s"],
    ["BEGIN", LOCAL, "SAVEPOINT s", "SET LOCAL lock_timeout = 0", "ROLLBACK TO s"],
    ["SET deadlock_timeout = '5s'"],
    [SET, "BEGIN", "SET LOCAL lock_timeout TO DEFAULT"],
]
OPTIONS = ["-c lock_timeout=5s", "-c lock_timeout=0", "-c search_path=x -clock_timeout=500", "--lock-timeout=5s", "-c deadlock_timeout=5s"]

results: list[bool] = []


def check(name: str, passed: object, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"PASS {name}" if passed else f"FAIL {name}   <<< {str(detail)[:1500]}", flush=True)


def tagged(sql: str, number: int) -> str:
    """The comment tells the findings apart."""
    return f"{sql} /* case {number} */"


def child(cases: list[Case], seen: str) -> None:
    """Behind the gate: every case in its own schema, then every way to set lock_timeout."""
    url = os.environ["DATABASE_URL"]
    with psycopg.connect(url, autocommit=True) as conn:
        for number, case in enumerate(cases):
            conn.execute(f"SET search_path TO {PREFIX}_{number}")
            for sql in (*case.before, tagged(case.sql.format(schema=f"{PREFIX}_{number}"), number)):
                conn.execute(sql)
    shown = []
    for number, (options, before) in enumerate([("", b) for b in TIMEOUTS] + [(o, b) for o in OPTIONS for b in ([], [SET, "RESET ALL"])]):
        with psycopg.connect(url, autocommit=True, options=options) as conn:
            for sql in before:
                conn.execute(sql)
            row = conn.execute("SHOW lock_timeout").fetchone()
            conn.execute(tagged(f"ALTER TABLE {PREFIX}.x ADD COLUMN c{number} int", 1000 + number))
            conn.execute("COMMIT")
            shown.append((f"{options} {before}", row and row[0]))
    Path(seen).write_text(json.dumps(shown))


def directly(conn: psycopg.Connection[Any], case: Case, schema: str) -> tuple[bool, set[str]]:
    """Whether the server went through a whole table, and the strong locks on what was there before.
    Ends as it began."""
    log: list[str] = []
    conn.add_notice_handler(lambda d: log.append(d.message_primary or ""))
    conn.execute(f"SET search_path TO {schema}")
    for sql in case.before:
        conn.execute(sql)
    oids = "SELECT oid::int, relname, relfilenode FROM pg_class WHERE relnamespace = %s::regnamespace"
    known = {oid: (name, node) for oid, name, node in conn.execute(oids, (schema,))}
    if case.alone:
        conn.execute("SET client_min_messages = debug1")
        conn.execute(case.sql.format(schema=schema))
        conn.execute("RESET client_min_messages")
        nodes = {oid: node for oid, _, node in conn.execute(oids, (schema,))}
        # The blocking kinds keep the relation and give it a new file. The locks are gone by now.
        moved = {name for oid, (name, node) in known.items() if nodes.get(oid, node) != node}
        return bool(moved), moved
    conn.execute("BEGIN")
    conn.execute("SET LOCAL client_min_messages = debug1")
    conn.execute(case.sql)
    conn.execute("RESET client_min_messages")
    held = conn.execute("SELECT relation::int, mode FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'relation'").fetchall()
    conn.execute("ROLLBACK")
    # A new text column can come with an empty table for its long values.
    work = any(w in line for w in WORK for line in log if "pg_toast" not in line)
    return work, {f"{known[oid][0]} {mode}" for oid, mode in held if oid in known and mode in STRONG}


def gate(folder: Path, cases: list[Case], *flags: str) -> tuple[int, dict[str, Any], list[tuple[str, str]], str]:
    report, seen = folder / "report.json", folder / "seen.json"
    for path in (report, seen):
        path.unlink(missing_ok=True)
    env = {**os.environ, "DATABASE_URL": DIRECT}
    env.pop("ROWTRAP_LICENSE_KEY", None)
    done = subprocess.run(
        [
            ROWTRAP, "ci-gate", "--upstream", UPSTREAM, "--block-unsafe-ddl", *flags, "--show-sql-literals", "--json-out", str(report),
            "--", sys.executable, __file__, "child", json.dumps(cases, default=list), str(seen),
        ],
        env=env, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert report.exists() and seen.exists(), done.stderr[-3000:]
    return done.returncode, json.loads(report.read_text())["safety"], json.loads(seen.read_text()), done.stderr


def set_up(conn: psycopg.Connection[Any], count: int) -> None:
    clean_up(conn)
    conn.execute(f"CREATE SCHEMA {PREFIX}; CREATE TABLE {PREFIX}.x (a int)")
    for number in range(count):
        conn.execute(f"CREATE SCHEMA {PREFIX}_{number}; SET search_path TO {PREFIX}_{number}; {SETUP}")


def clean_up(conn: psycopg.Connection[Any]) -> None:
    ours = "SELECT nspname FROM pg_namespace WHERE nspname = %s OR nspname LIKE %s"
    for (schema,) in conn.execute(ours, (PREFIX, PREFIX.replace("_", r"\_") + r"\_%")).fetchall():
        conn.execute(f"DROP SCHEMA {schema} CASCADE")


def main() -> int:
    with psycopg.connect(DIRECT, autocommit=True) as conn, tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        cases = CASES + GAPS + (POSTGRES_18 if conn.info.server_version >= 180000 else [])
        try:
            set_up(conn, len(cases))
            facts = [directly(conn, case, f"{PREFIX}_{n}") for n, case in enumerate(cases)]
            set_up(conn, len(cases))
            code, safety, shown, log = gate(folder, cases, "--require-lock-timeout")

            found: dict[int, set[str]] = {}
            for finding in safety["unsafe_ddl"]:
                _, tag, number = finding["sql"].partition("/* case ")
                if tag:
                    found.setdefault(int(number.split()[0]), set()).add(finding["rule"])
            for number, (case, (work, locks)) in enumerate(zip(cases, facts)):
                rules = found.get(number, set())
                check(f"{case.sql}: {', '.join(sorted(case.rules)) or 'not flagged'}", rules - {TIMEOUT} == case.rules, rules)
                agrees = bool(case.rules or case in GAPS) == (work and bool(locks)) or bool(case.rules & LOCK_ONLY and locks)
                check(f"  PostgreSQL agrees: {'goes through the table' if work else 'no scan'}, {sorted(locks) or 'no strong lock'}", agrees)
                if case.sql.startswith("CLUSTER"):
                    continue
                check(f"  {'needs' if locks else 'does not need'} a lock_timeout", (TIMEOUT in rules) == bool(locks), rules)
            for number, (what, value) in enumerate(shown):
                check(f"lock_timeout is {value} after {what}", (TIMEOUT in found.get(1000 + number, set())) == (value == "0"), found.get(1000 + number))
            check("both checks fail the run", code == 2 and "block-unsafe-ddl:" in log and "require-lock-timeout:" in log, log[-1500:])

            # The same on tables that the run created itself, which is what an empty database looks like.
            set_up(conn, len(cases))
            for number in range(len(cases)):
                conn.execute(f"DROP SCHEMA {PREFIX}_{number} CASCADE")
            setup = tuple(s for s in SETUP.split(";\n") if s.strip())
            fresh = [case for case in cases if "{schema}" not in case.sql]
            fresh = [case._replace(before=(f"CREATE SCHEMA {PREFIX}_{n}", *setup, *case.before)) for n, case in enumerate(fresh)]
            code, safety, _, log = gate(folder, fresh)
            check("nothing is flagged on tables of the same run", code == 0 and not safety["unsafe_ddl"], safety["unsafe_ddl"])
            exempt = sum(1 for case in fresh if case.rules)
            check(f"  and all {exempt} are counted, with their indexes", safety["ddl_on_new_tables"] >= exempt, safety)
        finally:
            clean_up(conn)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["child"]:
        child([Case(sql, set(rules), tuple(before), alone) for sql, rules, before, alone in json.loads(sys.argv[2])], sys.argv[3])
    else:
        sys.exit(main())
