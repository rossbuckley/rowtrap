#!/usr/bin/env python3
"""Tests that `stride ci-gate` finds N+1s over several connections, and names the right parent, with a
real binary and a real PostgreSQL.

    python tests/ci_gate_pool_test.py

Uses PGHOST, PGPORT, PGUSER and PGPASSWORD (never DATABASE_URL), and STRIDE_BIN or
target/release/stride. It creates two databases of its own and drops them at the end."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg

ROOT = Path(__file__).resolve().parent.parent
APP = [sys.executable, str(ROOT / "tests/ci_gate_fixtures/pool_app_test.py")]
STRIDE = os.environ.get("STRIDE_BIN", str(ROOT / "target/release/stride"))
UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
SERVER = f"postgresql://{os.environ.get('PGUSER', 'postgres')}@{UPSTREAM}"
DATABASES = [f"stride_pool_test_{os.getpid()}_{name}" for name in "ab"]
PRIVATE = ("PLANTED", "sk_live", "Müller", "日本")
AUTHORS = "authors.id -> books.author_id"

SCHEMA = """
CREATE TABLE authors (id int PRIMARY KEY, name text NOT NULL);
CREATE TABLE books (id int PRIMARY KEY, author_id int NOT NULL, title text NOT NULL);
CREATE TABLE tags (id int PRIMARY KEY);
CREATE TABLE dcim_interface (id int PRIMARY KEY, name text NOT NULL);
CREATE TABLE ipam_fhrpgroup (id int PRIMARY KEY);
CREATE TABLE ipam_ipaddress (id int PRIMARY KEY, assigned_object_id int NOT NULL, group_id int NOT NULL);
CREATE TABLE accounts (id uuid PRIMARY KEY);
CREATE TABLE member (member_id uuid PRIMARY KEY);
CREATE TABLE categories (id uuid PRIMARY KEY, parent_id uuid);
CREATE TABLE invoices (id int PRIMARY KEY, number int NOT NULL, payer_id uuid NOT NULL);
INSERT INTO authors SELECT g, 'author ' || g FROM generate_series(1, 50) g;
INSERT INTO books SELECT g, 1 + g % 50, 'book ' || g FROM generate_series(1, 200) g;
INSERT INTO tags SELECT generate_series(1, 50);
INSERT INTO dcim_interface SELECT g, 'eth' || g FROM generate_series(1, 50) g;
INSERT INTO ipam_fhrpgroup SELECT generate_series(1, 5);
INSERT INTO ipam_ipaddress SELECT g, 1 + g % 5, 1 + g % 5 FROM generate_series(1, 50) g;
INSERT INTO accounts SELECT gen_random_uuid() FROM generate_series(1, 6);
INSERT INTO member SELECT id FROM accounts;
INSERT INTO categories SELECT gen_random_uuid() FROM generate_series(1, 5);
INSERT INTO categories SELECT gen_random_uuid(), id FROM categories;
INSERT INTO invoices SELECT row_number() OVER (), 1, id FROM accounts;
"""

results: list[bool] = []
# Every run has its own gate, port and folder, so independent runs can overlap.
RUNNERS = ThreadPoolExecutor(4)


def check(name: str, passed: object, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"PASS {name}" if passed else f"FAIL {name}   <<< {str(detail)[:1500]}", flush=True)


@dataclass
class Gate:
    code: int
    log: str
    chains: list[dict[str, Any]]
    everything: str
    baseline: bytes

    @property
    def keys(self) -> list[str]:
        return sorted(c["join_key"] for c in self.chains)


def gate(*scenarios: str, flags: tuple[str, ...] = ()) -> Gate:
    with tempfile.TemporaryDirectory(prefix="stride pool ") as folder:
        out = {kind: Path(folder, f"report.{kind}") for kind in ("json", "markdown", "html", "junit")}
        reports = [arg for kind, path in out.items() for arg in (f"--{kind}-out", str(path))]
        env = {**os.environ, "DATABASE_URL": f"{SERVER}/{DATABASES[0]}", "OTHER_DB": DATABASES[1]}
        env.pop("STRIDE_LICENSE_KEY", None)
        done = subprocess.run(
            [STRIDE, "ci-gate", "--upstream", UPSTREAM, *reports, *flags, "--", *APP, *scenarios],
            cwd=folder, env=env, capture_output=True, text=True, timeout=120,
        )
        texts = [p.read_text() for p in out.values() if p.exists()]
        chains = json.loads(out["json"].read_text())["audit"]["chains"] if out["json"].exists() else []
        baseline = Path(folder, "b.json")
        saved = baseline.read_bytes() if baseline.exists() else b""
        log = done.stdout + done.stderr
        return Gate(done.returncode, log, chains, "\n".join([*texts, log, saved.decode()]), saved)


def writes(*scenarios: str) -> Gate:
    return gate(*scenarios, flags=("--write-baseline", "b.json"))


def finds(*cases: tuple[str, str, str, int | None]) -> None:
    """Each case: name, scenario, the only chain it must report, and its number of child queries."""
    for (name, _, key, queries), run in zip(cases, RUNNERS.map(lambda c: gate(c[1]), cases)):
        counted = queries is None or [c["observed_child_queries"] for c in run.chains] == [queries]
        check(name, run.code == 2 and run.keys == [key] and counted, (run.code, run.chains, run.log))


def passes(*cases: tuple[str, str]) -> None:
    for (name, _), run in zip(cases, RUNNERS.map(lambda c: gate(c[1]), cases)):
        check(name, run.code == 0 and run.chains == [], (run.code, run.keys, run.log))


def test_pooled_n1_is_found() -> None:
    finds(
        ("parent on connection 1, children on 2 to 4", "pooled", AUTHORS, 9),
        ("3 rows on 3 connections, including the parent's", "pooled_min", AUTHORS, 3),
        ("20 rows on 3 connections, including the parent's", "pooled_shared", AUTHORS, 20),
        ("connections that have seen other tables with the same ids", "pooled_again", AUTHORS, None),
        ("many-to-one", "many_to_one", "books.author_id -> authors.id", None),
        ("role-named key with UUIDs", "uuid_role", "accounts.id -> invoices.payer_id", None),
        ("self-referencing key: the children of each row", "tree_down", "categories.id -> categories.parent_id", 5),
        ("self-referencing key: the parent of each row", "tree_up", "categories.parent_id -> categories.id", 5),
        ("one connection re-reading its own rows by id", "reread_single", "accounts.id -> accounts.id", None),
        ("a loop that takes longer than the time limit", "slow_loop", AUTHORS, 6),
        ("all children on a second connection while the first waits", "held", AUTHORS, 6),
        ("the first connection moving on does not undo the finding", "held_then_busy", AUTHORS, None),
        ("a new connection for every query", "reconnect", AUTHORS, None),
    )


def test_no_false_positives() -> None:
    passes(
        ("two parallel workers with the same small ids", "workers"),
        ("2 parent rows are not enough", "pooled_two"),
        ("eager loading over two connections", "eager"),
        ("a role-named key with small ids", "role_small_ids"),
        ("requests that re-read listed rows by id, UUIDs", "reread_uuid"),
        ("requests that re-read listed rows by id, small ids", "reread_small_ids"),
        ("requests that re-read listed rows by a key named after the table", "reread_named_key"),
        ("requests that re-read rows listed under an alias", "reread_alias"),
        ("requests that all use a second connection", "reread_held"),
        ("a parent query 1 second earlier", "seconds_apart"),
        ("a parent query 1 second earlier, matched by other queries since", "busy_app"),
        ("a parent query in another database", "other_database"),
    )


def test_small_id_collisions() -> None:
    by_object = "ipam_fhrpgroup.id -> ipam_ipaddress.assigned_object_id"
    finds(
        ("small ids: the most recent parent", "netbox_recent", by_object, None),
        ("small ids: the parent whose ids fit", "netbox_fit", by_object, None),
        ("small ids: the parent that the column hints at", "netbox_name", "ipam_fhrpgroup.id -> ipam_ipaddress.group_id", None),
    )


def test_baseline_and_redaction() -> None:
    one, many, run = RUNNERS.map(writes, ("single", "pooled", "pooled_private"))
    check("a pooled N+1 has the same baseline entry as on one connection", one.baseline and one.baseline == many.baseline, (one.log, many.log))
    mixed = ("pooled", "pooled_again", "netbox_fit", "many_to_one")
    different = [r.baseline for r in RUNNERS.map(lambda _: writes(*mixed), range(6))]
    check("6 runs write the same bytes", different[0] and len(set(different)) == 1, set(different))
    check("private values: the chain is found", run.keys == [AUTHORS] and run.code == 0, run.log)
    leaks = [p for p in PRIVATE if p in run.everything]
    check("private values are in no report, log or baseline", not leaks and "books" in run.everything, leaks)


def test_stable_under_load() -> None:
    """Timing must not decide what is found."""
    with ThreadPoolExecutor(8) as threads:
        runs = list(threads.map(lambda i: gate("pooled" if i % 2 else "workers"), range(32)))
    wrong = [(i, r.code, r.keys) for i, r in enumerate(runs) if (r.code, r.keys) != ((2, [AUTHORS]) if i % 2 else (0, []))]
    check("32 runs, 8 at a time: 16 found, 16 clean", not wrong, wrong)


def main() -> int:
    with psycopg.connect(f"{SERVER}/postgres", autocommit=True) as admin:
        try:
            for name in DATABASES:
                admin.execute(f"CREATE DATABASE {name}")
                with psycopg.connect(f"{SERVER}/{name}", autocommit=True) as conn:
                    conn.execute(SCHEMA)
            for name, test in list(globals().items()):
                if name.startswith("test_"):
                    test()
        finally:
            for name in DATABASES:
                admin.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
