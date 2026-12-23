#!/usr/bin/env python3
"""Tests that `rowtrap ci-gate` finds N+1s over several connections, and names the right parent, and that
`rowtrap audit` finds the same, with a real binary and a real PostgreSQL.

    python tests/ci_gate_pool_test.py

Uses PGHOST, PGPORT, PGUSER and PGPASSWORD (never DATABASE_URL), and ROWTRAP_BIN or
target/release/rowtrap. It creates two databases of its own and drops them at the end."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg

ROOT = Path(__file__).resolve().parent.parent
APP = [sys.executable, str(ROOT / "tests/ci_gate_fixtures/pool_app_test.py")]
ROWTRAP = os.environ.get("ROWTRAP_BIN", str(ROOT / "target/release/rowtrap"))
UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
SERVER = f"postgresql://{os.environ.get('PGUSER', 'postgres')}@{UPSTREAM}"
DATABASES = [f"rowtrap_pool_test_{os.getpid()}_{name}" for name in "ab"]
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
    report: dict[str, Any]
    markdown: str

    @property
    def keys(self) -> list[str]:
        return sorted(c["join_key"] for c in self.chains)


def gate(*scenarios: str, flags: tuple[str, ...] = (), comments: str = "", known: bytes = b"") -> Gate:
    with tempfile.TemporaryDirectory(prefix="rowtrap pool ") as folder:
        out = {kind: Path(folder, f"report.{kind}") for kind in ("json", "markdown", "html", "junit")}
        reports = [arg for kind, path in out.items() for arg in (f"--{kind}-out", str(path))]
        env = {**os.environ, "DATABASE_URL": f"{SERVER}/{DATABASES[0]}", "OTHER_DB": DATABASES[1], "SQL_COMMENTS": comments}
        env.pop("ROWTRAP_LICENSE_KEY", None)
        if known:
            Path(folder, "known.json").write_bytes(known)
            flags = (*flags, "--baseline", "known.json")
        done = subprocess.run(
            [ROWTRAP, "ci-gate", "--upstream", UPSTREAM, *reports, *flags, "--", *APP, *scenarios],
            cwd=folder, env=env, capture_output=True, text=True, timeout=120,
        )
        texts = {kind: p.read_text() for kind, p in out.items() if p.exists()}
        report = json.loads(texts.get("json", "{}"))
        chains = report["audit"]["chains"] if report else []
        baseline = Path(folder, "b.json")
        saved = baseline.read_bytes() if baseline.exists() else b""
        log = done.stdout + done.stderr
        return Gate(done.returncode, log, chains, "\n".join([*texts.values(), log, saved.decode()]), saved, report, texts.get("markdown", ""))


def writes(*scenarios: str) -> Gate:
    return gate(*scenarios, flags=("--write-baseline", "b.json"))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def audit(*scenarios: str, comments: str = "") -> tuple[dict[str, Any], str]:
    """Runs the scenarios behind `rowtrap audit` with its default settings: the JSON report and the receipt."""
    port, metrics = free_port(), free_port()
    with tempfile.TemporaryDirectory(prefix="rowtrap audit ") as folder:
        out, log = Path(folder, "audit.json"), Path(folder, "log")
        env = {**os.environ, "DATABASE_URL": f"{SERVER}/{DATABASES[0]}".replace(UPSTREAM, f"127.0.0.1:{port}"), "OTHER_DB": DATABASES[1], "SQL_COMMENTS": comments}
        with log.open("w") as sink:
            tap = subprocess.Popen(
                [ROWTRAP, "audit", "--listen", f"127.0.0.1:{port}", "--metrics-listen", f"127.0.0.1:{metrics}", "--upstream", UPSTREAM, "--json-out", str(out)],
                stdout=sink, stderr=subprocess.STDOUT,
            )
            try:
                for _ in range(200):
                    try:
                        urllib.request.urlopen(f"http://127.0.0.1:{metrics}/readyz", timeout=1).close()
                        break
                    except OSError:
                        time.sleep(0.05)
                subprocess.run([*APP, *scenarios], env=env, check=True, capture_output=True, timeout=120)
            finally:
                tap.send_signal(signal.SIGINT)
                tap.wait(timeout=30)
        return json.loads(out.read_text()), log.read_text()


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


def test_loops_that_do_more_than_read() -> None:
    finds(
        ("a loop that locks rows", "locking", AUTHORS, 9),
        ("a loop that locks rows without their keys", "locking_no_key", AUTHORS, 9),
        ("a loop that calls a volatile function", "volatile", AUTHORS, 9),
        ("a loop that writes on every pass", "saving", AUTHORS, 9),
        ("a loop with a transaction in every pass", "committing", AUTHORS, 9),
    )
    # The proxy may not touch the first two, so `audit` does not promise to save them.
    for scenario in ("locking", "volatile"):
        report, _ = audit(scenario)
        check(f"audit promises nothing for: {scenario}", report["queries_eliminated"] == 0, report["chains"])


def test_possible_loops() -> None:
    run, strict, tests, proven = RUNNERS.map(
        lambda c: gate(c[0], flags=c[1], comments="sqlcommenter"),
        [("no_parent", ()), ("no_parent", ("--max-possible-loops", "0")), ("no_parent_tests", ("--max-possible-loops", "0")), ("single", ("--max-possible-loops", "0"))],
    )
    loops = run.report["safety"]["possible_loops"]
    check("a loop without a parent query is listed and does not fail", run.code == 0 and [(l["longest"], l["origin"]) for l in loops] == [(9, ORIGINS["sqlcommenter"])], (loops, run.log))
    check("it is in the terminal and in the Markdown", all("9 queries in a row" in text for text in (run.log, run.markdown)), run.log)
    check("--max-possible-loops 0 fails it", strict.code == 2 and "possible loop" in strict.report["verdict"], strict.log)
    check("lookups in separate tests are no loop", tests.code == 0 and tests.report["safety"]["possible_loops"] == [], tests.log)
    check("a proven N+1 is not listed twice", proven.keys == [AUTHORS] and proven.report["safety"]["possible_loops"] == [], proven.log)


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


def test_old_names() -> None:
    """Rowtrap was called STRIDE before v1.4.0. Test commands may still use the old variables."""
    script = 'for v in PORT HOST ADDR METRICS_URL; do n=ROWTRAP_$v o=STRIDE_$v; [ -n "${!n}" ] && [ "${!n}" = "${!o}" ] || exit 9; done; [ -z "${ROWTRAP_LICENSE_KEY+x}${STRIDE_LICENSE_KEY+x}" ] || exit 8'
    for name in ("ROWTRAP", "STRIDE"):
        env = {**os.environ, f"{name}_LICENSE_KEY": "stride1.not.valid"}
        done = subprocess.run([ROWTRAP, "ci-gate", "--upstream", UPSTREAM, "--allow-zero-queries", "--", "true"], env=env, capture_output=True, text=True)
        check(f"{name}_LICENSE_KEY is read", done.returncode == 3, (done.returncode, done.stderr))
        env[f"{name}_LICENSE_KEY"] = ""
        done = subprocess.run([ROWTRAP, "ci-gate", "--upstream", UPSTREAM, "--allow-zero-queries", "--", "bash", "-c", script], env=env, capture_output=True, text=True)
        check(f"the test command gets both sets of variables, and no {name}_LICENSE_KEY", done.returncode == 0, (done.returncode, done.stderr))


def test_waste() -> None:
    run = gate("cheap_and_slow")
    slow, cheap = run.chains if len(run.chains) == 2 else ({}, {})
    check(
        "the chain that costs the most time comes first, not the one with the most queries",
        slow.get("child_table") == "ipam_ipaddress"
        and slow["db_time_ms"] > cheap["db_time_ms"] > 0
        and slow["observed_child_queries"] < cheap["observed_child_queries"],
        run.log,
    )
    audit, waste = run.report["audit"], run.report["audit"]["waste"]
    times, counts = (sum(c[field] for c in run.chains) for field in ("db_time_ms", "observed_child_queries"))
    check("the chains add up to the totals", abs(waste["n1"]["db_time_ms"] - times) < 0.01 and waste["n1_queries"] == counts == 25, waste)
    check(
        "shares are parts of the whole run, other queries included",
        audit["intercepted_queries"] == 28
        and abs(waste["n1"]["share_of_queries_pct"] - 100 * 25 / 28) < 0.01
        and waste["total_db_time_ms"] > 200 + times
        and abs(waste["n1"]["share_of_db_time_pct"] - 100 * times / waste["total_db_time_ms"]) < 0.01,
        waste,
    )
    check(
        "terminal and Markdown show the table",
        "Waste summary: 2 N+1 chains took 89.3% of all queries" in run.log
        and "| Chain | Origin | Queries | DB Time | Share of Total |" in run.markdown
        and "called from" not in run.everything,
        run.log,
    )
    # The rows of the first list are in the second one too, so their books fit both.
    run = gate("overlap")
    waste = run.report["audit"]["waste"]
    check(
        "a query that fits two parents counts once in the headline",
        waste["n1_queries"] <= 29 and waste["n1"]["share_of_queries_pct"] <= 100 * 29 / 31 + 0.01
        and max(c["observed_child_queries"] for c in run.chains) == 20,
        (waste, run.log),
    )
    run = gate("eager")
    check("no N+1, no waste summary", run.code == 0 and "Waste summary" not in run.log + run.markdown, run.log)


ORIGINS = {
    "sqlcommenter": "app/views.py:42 (/authors)",
    "marginalia": "authors#books",
    "plain": "app/views.py:42",
}


def test_comments() -> None:
    # Every query here fits only one parent, and no loop is counted partly by its parent's connection
    # (as in `pooled_shared`, whose savings vary by one), so the numbers must be the same in each run.
    scenarios = ("pooled", "many_to_one", "netbox_fit")
    plain = gate(*scenarios, flags=("--write-baseline", "b.json"))
    for (kind, origin), run in zip(ORIGINS.items(), RUNNERS.map(lambda k: gate(*scenarios, flags=("--write-baseline", "b.json"), comments=k), ORIGINS)):
        check(f"{kind}: comments do not change the baseline", plain.baseline and run.baseline == plain.baseline, run.baseline)
        found = [(c["join_key"], c["observed_child_queries"], c["amplification"]) for c in sorted(run.chains, key=lambda c: c["join_key"])]
        expected = [(c["join_key"], c["observed_child_queries"], c["amplification"]) for c in sorted(plain.chains, key=lambda c: c["join_key"])]
        check(f"{kind}: comments do not change what is found", found == expected and len(found) == 3, (found, expected))
        check(f"{kind}: every chain has its call site", [c.get("origin") for c in run.chains] == [origin] * 3, run.chains)
        leaks = [p for p in (*PRIVATE, "traceparent", "request_id") if p in run.everything]
        check(f"{kind}: nothing else from the comment is in a report", not leaks, leaks)
        known = gate(*scenarios, comments=kind, known=plain.baseline)
        check(f"{kind}: a baseline made without comments still holds", known.code == 0 and known.report["verdict"] == "PASS", known.log)
    run = gate("single", flags=("--max-unbounded-rows", "4"), comments="sqlcommenter")
    selects = run.report["safety"]["unbounded_selects"]
    check("an unbounded SELECT has its call site", [s.get("origin") for s in selects] == [ORIGINS["sqlcommenter"]], selects)
    check("the call site is in the terminal and in the Markdown table", all(ORIGINS["sqlcommenter"] in text for text in (run.log, run.markdown)), run.log)


def test_audit_matches_ci_gate() -> None:
    """`rowtrap audit` follows loops across connections with the same index and limits as the gate."""
    pooled = ("pooled", "pooled_min", "pooled_shared", "many_to_one", "uuid_role", "tree_down", "held", "slow_loop", "reconnect")
    clean = ("workers", "pooled_two", "eager", "reread_uuid", "role_small_ids", "seconds_apart", "busy_app", "other_database")

    def found(chains: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
        return sorted((c["join_key"], c["observed_child_queries"], c.get("origin")) for c in chains)

    gates = RUNNERS.map(lambda s: gate(s, comments="sqlcommenter"), (*pooled, *clean))
    audits = RUNNERS.map(lambda s: audit(s, comments="sqlcommenter"), (*pooled, *clean))
    for scenario, run, (report, receipt) in zip((*pooled, *clean), gates, audits):
        same = found(report["chains"]) == found(run.chains) and report["intercepted_queries"] == run.report["audit"]["intercepted_queries"]
        check(f"audit and ci-gate agree: {scenario}", same and len(run.chains) == (scenario in pooled), (found(report["chains"]), found(run.chains), receipt))

    # Every child query of `pooled` runs on another connection than its parent. The proxy could save none.
    report, receipt = audit("pooled")
    saved = report["queries_eliminated"]
    check(
        "audit says which savings need a code fix",
        saved > 0 and report["queries_eliminated_across_connections"] == saved and f"Only by Fixing the Code      : {saved} of those" in receipt,
        receipt,
    )
    report, receipt = audit("single")
    check(
        "on one connection there are none",
        report["queries_eliminated"] > 0 and report["queries_eliminated_across_connections"] == 0 and "Only by Fixing" not in receipt,
        receipt,
    )


def test_count_does_not_depend_on_timing() -> None:
    """The parent's connection hands its first lookup over to the pool, or back, while others report."""
    runs = int(os.environ.get("POOL_COUNT_RUNS", "100"))
    with ThreadPoolExecutor(8) as threads:
        counts = Counter(tuple(c["observed_child_queries"] for c in r.chains) for r in threads.map(lambda _: gate("pooled_shared"), range(runs)))
    check(f"20 rows on 3 connections are counted as 20 in {runs} of {runs} runs", counts == {(20,): runs}, counts)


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
