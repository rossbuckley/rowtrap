#!/usr/bin/env python3
"""Tests the locks that `rowtrap ci-gate --block-unsafe-ddl` reports, against a real PostgreSQL.

    python tests/ci_gate_lock_test.py

Before a migration commits, a second connection tries to read and write every table. The report has
to name exactly those where the read had to wait.

Uses the database from setup_pg.sh (PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE; never
DATABASE_URL), and ROWTRAP_BIN or target/release/rowtrap. It only touches its own schema and leaves
nothing behind."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import psycopg

ROOT = Path(__file__).resolve().parent.parent
ROWTRAP = os.environ.get("ROWTRAP_BIN", str(ROOT / "target/release/rowtrap"))
UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
DIRECT = f"postgresql://{os.environ.get('PGUSER', 'postgres')}@{UPSTREAM}/{os.environ.get('PGDATABASE', 'rowtrap')}"
SCHEMA = "rowtrap_lock_test"
SETUP = f"""
DROP SCHEMA IF EXISTS {SCHEMA} CASCADE;
CREATE SCHEMA {SCHEMA};
SET search_path TO {SCHEMA};
CREATE TABLE r (id int PRIMARY KEY);
CREATE TABLE t (id int PRIMARY KEY, a int, CONSTRAINT c CHECK (a < 100) NOT VALID);
CREATE INDEX t_a ON t (a);
CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();
CREATE TABLE d (id int, a int);
CREATE TABLE other (id int, a int);
CREATE TABLE p (id int) PARTITION BY RANGE (id);
CREATE TABLE p1 (id int);
CREATE TABLE p2 PARTITION OF p FOR VALUES FROM (100) TO (200);
"""
TABLES = ("r", "t", "d", "other", "p", "p1", "p2")
INDEX_T = "CREATE INDEX i ON t (id, a)"
INDEX_OTHER = "CREATE INDEX i ON other (a)"
ADD_COLUMN = "ALTER TABLE t ADD COLUMN b int"
NEW_TABLE = ["CREATE TABLE n (id int, a int)", "ALTER TABLE n ADD COLUMN b int", "CREATE INDEX n_a ON n (a)"]

results: list[bool] = []


def check(name: str, passed: object, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"PASS {name}" if passed else f"FAIL {name}   <<< {str(detail)[:1500]}", flush=True)


def child(statements: list[str], seen: str) -> None:
    """The migration: behind the gate, except for the probes, which use their own connection."""
    waits: dict[str, list[str]] = {"read": [], "write": []}
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
        conn.execute(f"SET search_path TO {SCHEMA}")
        for sql in statements:
            if sql != "PROBE":
                conn.execute(sql)
                continue
            with psycopg.connect(DIRECT, autocommit=True) as other:
                other.execute(f"SET search_path TO {SCHEMA}; SET lock_timeout = '60ms'")
                for table in TABLES:
                    for kind, probe in (("read", f"SELECT FROM {table}"), ("write", f"DELETE FROM {table}")):
                        try:
                            other.execute(probe)
                        except psycopg.errors.LockNotAvailable:
                            waits[kind].append(table)
    Path(seen).write_text(json.dumps(waits))


class Run:
    def __init__(self, folder: Path, statements: list[str], markdown_flag: str = "--markdown-out") -> None:
        with psycopg.connect(DIRECT, autocommit=True) as conn:
            conn.execute(SETUP)
        out = {kind: folder / f"report.{kind}" for kind in ("json", "md", "html", "xml", "seen")}
        for path in out.values():
            path.unlink(missing_ok=True)
        env = {**os.environ, "DATABASE_URL": DIRECT}
        env.pop("ROWTRAP_LICENSE_KEY", None)
        done = subprocess.run(
            [
                ROWTRAP, "ci-gate", "--upstream", UPSTREAM, "--block-unsafe-ddl",
                "--json-out", str(out["json"]), markdown_flag, str(out["md"]),
                "--html-out", str(out["html"]), "--junit-out", str(out["xml"]),
                "--", sys.executable, __file__, "child", json.dumps(statements), str(out["seen"]),
            ],
            env=env, capture_output=True, text=True, timeout=120,
        )  # fmt: skip
        self.code, self.log = done.returncode, done.stderr
        assert out["json"].exists() and out["seen"].exists(), done.stderr[-2000:]
        self.safety: dict[str, Any] = json.loads(out["json"].read_text())["safety"]
        self.waits: dict[str, list[str]] = json.loads(out["seen"].read_text())
        self.markdown, self.html, self.junit = (out[k].read_text() for k in ("md", "html", "xml"))

    @property
    def risk(self) -> str:
        found = [d for d in self.safety["unsafe_ddl"] if d["rule"] == "create-index-without-concurrently"]
        return found[-1]["lock_risk"] if found else ""

    def blocks_reads_on(self) -> list[str]:
        """The tables that the report says cannot be read."""
        named = re.search(r"ACCESS EXCLUSIVE lock on (.*?), which", self.risk)
        rest = re.search(r"The same goes for (.*)\.$", self.risk)
        names = ", ".join(m.group(1) for m in (named, rest) if m)
        return sorted(n for n in names.replace("the table of index t_a", "t").split(", ") if n)


def transaction(*statements: str) -> list[str]:
    return ["BEGIN", *statements, "PROBE", "COMMIT"]


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)

        def run(statements: list[str], flag: str = "--markdown-out") -> Run:
            return Run(folder, statements, flag)

        alone = run(transaction(INDEX_T))
        check(
            "1. an index alone blocks writes, not reads",
            alone.code == 2 and "every write to the table waits" in alone.risk and "reads" not in alone.risk,
            alone.risk,
        )
        check("1. PostgreSQL agrees", alone.waits == {"read": [], "write": ["t"]}, alone.waits)

        same = run(transaction(ADD_COLUMN, INDEX_T))
        check(
            "2. after ALTER TABLE on the same table, reads and writes wait",
            same.code == 2 and "ACCESS EXCLUSIVE lock on t," in same.risk and "both reads and writes on t wait" in same.risk,
            same.risk,
        )
        check("2. PostgreSQL agrees", same.waits == {"read": ["t"], "write": ["t"]}, same.waits)
        everywhere = (same.log, same.markdown, same.html, same.junit)
        check("2. every report says so", all("both reads and writes on t wait" in out for out in everywhere))
        check("2. the caveat is printed", all("not how many rows a table has" in o for o in (same.markdown, same.html)))

        different = run(transaction(ADD_COLUMN, INDEX_OTHER))
        check(
            "3. an index on another table names the locked one",
            "Takes a SHARE lock" in different.risk and "both reads and writes on t wait" in different.risk,
            different.risk,
        )
        check("3. PostgreSQL agrees", different.waits == {"read": ["t"], "write": ["t", "other"]}, different.waits)

        new = run(["BEGIN", *NEW_TABLE, "COMMIT", "ALTER TABLE n ADD COLUMN c int", "CREATE INDEX n_b ON n (b)"])
        check(
            "4. a new table is clean",
            new.code == 0 and not new.safety["unsafe_ddl"] and new.safety["ddl_on_new_tables"] == 2,
            new.safety,
        )
        mixed = run(transaction(*NEW_TABLE, INDEX_T))
        check(
            "4. nor is it named in the finding for an existing one",
            mixed.risk == alone.risk and len(mixed.safety["unsafe_ddl"]) == 1,
            mixed.safety,
        )

        committed = run(["BEGIN", ADD_COLUMN, "COMMIT", *transaction(INDEX_T)])
        check("5. a committed ALTER TABLE is not held against it", committed.risk == alone.risk, committed.risk)
        check("5. PostgreSQL agrees", committed.waits == alone.waits, committed.waits)

        undone = run(["BEGIN", ADD_COLUMN, "ROLLBACK", *transaction(INDEX_T)])
        check("6. ROLLBACK clears the locks", undone.risk == alone.risk, undone.risk)
        check("6. PostgreSQL agrees", undone.waits == alone.waits, undone.waits)

        short = run(transaction(ADD_COLUMN, INDEX_T), "--md-out")
        check("7. --md-out writes what --markdown-out writes", short.markdown == same.markdown, short.markdown)

        # Which statements lock out readers, and until when: the report against the server.
        for before in (
            ["ALTER TABLE t ADD COLUMN b int REFERENCES r"],
            ["ALTER TABLE t ADD CONSTRAINT q CHECK (a > 0) NOT VALID"],
            ["ALTER TABLE t ADD CONSTRAINT q FOREIGN KEY (a) REFERENCES r NOT VALID"],
            ["ALTER TABLE t VALIDATE CONSTRAINT c"],
            ["ALTER TABLE t VALIDATE CONSTRAINT c, ADD COLUMN b int"],
            ["ALTER TABLE t ALTER COLUMN a SET STATISTICS 5"],
            ["ALTER TABLE t ALTER a SET (n_distinct = 5)"],
            ["ALTER TABLE t ALTER a SET DEFAULT 1"],
            ["ALTER TABLE t ALTER a SET NOT NULL"],
            ["ALTER TABLE t SET (fillfactor = 50)"],
            ["ALTER TABLE t RESET (fillfactor)"],
            ["ALTER TABLE t CLUSTER ON t_a"],
            ["ALTER TABLE t SET WITHOUT CLUSTER"],
            ["ALTER TABLE t DISABLE TRIGGER g"],
            ["ALTER TABLE t ENABLE ALWAYS TRIGGER g"],
            ["ALTER TABLE t RENAME COLUMN a TO b"],
            ["ALTER TABLE t RENAME TO u"],
            ["ALTER TABLE t ADD COLUMN IF NOT EXISTS a int"],
            ["ALTER TABLE t DROP COLUMN IF EXISTS nope"],
            ["ALTER TABLE IF EXISTS t ADD COLUMN b int"],
            ["ALTER TABLE IF EXISTS nope ADD COLUMN b int"],
            ["ALTER TABLE p ATTACH PARTITION p1 FOR VALUES FROM (1) TO (10)"],
            ["ALTER TABLE p DETACH PARTITION p2"],
            ["ALTER INDEX t_a RENAME TO t_b"],
            ["DROP INDEX t_a"],
            ["DROP INDEX IF EXISTS nope"],
            ["DROP TABLE d"],
            ["DROP TABLE IF EXISTS nope"],
            ["TRUNCATE t, d"],
            ["LOCK TABLE t"],
            ["LOCK TABLE t IN SHARE MODE"],
            ["SAVEPOINT s", ADD_COLUMN, "ROLLBACK TO SAVEPOINT s"],
            ["SAVEPOINT s", ADD_COLUMN, "RELEASE SAVEPOINT s"],
            ["ALTER TABLE d ADD COLUMN b int", "SAVEPOINT s", ADD_COLUMN, "ROLLBACK TO s"],
            ["SAVEPOINT s", ADD_COLUMN, "SAVEPOINT s", "RELEASE s", "ROLLBACK TO s"],
        ):
            got = run(transaction(*before, INDEX_OTHER))
            check(f"{'; '.join(before)}: {got.waits['read'] or 'reads continue'}", got.blocks_reads_on() == sorted(got.waits["read"]), got.risk)
    with psycopg.connect(DIRECT, autocommit=True) as conn:
        conn.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["child"]:
        child(json.loads(sys.argv[2]), sys.argv[3])
    else:
        sys.exit(main())
