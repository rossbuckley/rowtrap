#!/usr/bin/env python3
"""Tests `rowtrap ci-gate --baseline` and `--write-baseline` with a real binary and a real PostgreSQL.

    python tests/ci_gate_baseline_test.py

Uses the database from setup_pg.sh (PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE; never
DATABASE_URL), and ROWTRAP_BIN or target/release/rowtrap. It leaves nothing behind."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parent.parent
APP = [sys.executable, str(ROOT / "tests/ci_gate_fixtures/legacy_app_test.py")]
ROWTRAP = os.environ.get("ROWTRAP_BIN", str(ROOT / "target/release/rowtrap"))
UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
DATABASE_URL = f"postgresql://{os.environ.get('PGUSER', 'postgres')}@{UPSTREAM}/{os.environ.get('PGDATABASE', 'rowtrap')}"
PRIVATE = ("PLANTED", "sk_live", "alice", "Müller", "日本")

results: list[bool] = []


def check(name: str, passed: object, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"PASS {name}" if passed else f"FAIL {name}   <<< {str(detail)[:1500]}", flush=True)


@dataclass
class Gate:
    code: int
    log: str
    ran: bool
    report: dict[str, Any]
    markdown: str
    html: str
    junit: str

    def everywhere(self, text: str) -> bool:
        """In every report, ignoring escapes."""
        plain = self.junit.replace("&gt;", ">"), self.html.replace("&gt;", ">")
        return all(text in out for out in (self.markdown, *plain))


class Workspace:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.file = folder / ".rowtrap-baseline.json"

    def gate(self, app: str, *flags: str) -> Gate:
        """Runs the app's tests, for example "items events --rows 20", behind the gate."""
        out = {kind: self.folder / f"report.{kind}" for kind in ("json", "md", "html", "xml")}
        mark = self.folder / "ran"
        for path in (*out.values(), mark):
            path.unlink(missing_ok=True)
        reports = ["--json-out", out["json"], "--markdown-out", out["md"], "--html-out", out["html"], "--junit-out", out["xml"]]
        env = {**os.environ, "DATABASE_URL": DATABASE_URL, "RAN_MARK": str(mark)}
        env.pop("ROWTRAP_LICENSE_KEY", None)
        done = subprocess.run(
            [ROWTRAP, "ci-gate", "--upstream", UPSTREAM, *map(str, reports), *flags, "--", *APP, *app.split()],
            cwd=self.folder,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

        def text(kind: str) -> str:
            return out[kind].read_text() if out[kind].exists() else ""

        report = json.loads(text("json") or "{}")
        return Gate(done.returncode, done.stdout + done.stderr, mark.exists(), report, text("md"), text("html"), text("xml"))

    def write(self, app: str, *flags: str) -> Gate:
        return self.gate(app, "--write-baseline", self.file.name, *flags)

    def compare(self, app: str, *flags: str) -> Gate:
        return self.gate(app, "--baseline", self.file.name, *flags)


def test_new_problem_behind_a_fixed_one(w: Workspace) -> None:
    run = w.write("items events export_users")
    data = json.loads(w.file.read_text())
    check("writing records everything and passes", run.code == 0 and "2 N+1 chains and 1 unbounded SELECT recorded" in run.log, run.log)
    check(
        "the file has a version and two sorted lists",
        list(data) == ["version", "n1_chains", "unbounded_selects"]
        and data["version"] == 1
        and [e["join_key"] for e in data["n1_chains"]] == ["orders.id -> order_items.order_id", "orders.id -> shipping_events.order_id"]
        and [e["sql"] for e in data["unbounded_selects"]] == ["select id, email from users where email <> ? and id <= ?"]
        and all(re.fullmatch("[0-9a-f]{64}", e["fingerprint"]) for kind in ("n1_chains", "unbounded_selects") for e in data[kind]),
        data,
    )
    run = w.compare("items events export_users")
    check("the same problems are suppressed", run.code == 0 and run.report["verdict"] == "PASS", run.log)
    check("the count of suppressed findings is in every report", run.everywhere("New findings: 0. Suppressed by .rowtrap-baseline.json: 3 (2 N+1 chains and 1 unbounded SELECT)"), run.markdown)

    # `events` is fixed and `picked` is new, so the number of chains is still 2.
    run = w.gate("items picked", "--max-n1-chains", "2")
    check("a raw --max-n1-chains count misses one fixed and one new N+1", run.code == 0, run.log)
    run = w.compare("items picked export_users")
    check("a baseline fails on one fixed and one new N+1", run.code == 2 and run.report["verdict"] == "FAIL: N+1 policy violation", run.log)
    check(
        "only the new N+1 is blamed",
        run.report["baseline"]["new_n1_chains"] == 1
        and [c["child_sql_example"][:10] for c in run.report["audit"]["chains"] if c["rank"] in run.report["violating_chain_ranks"]]
        == ["SELECT qty"]
        and [c.get("baselined", False) for c in run.report["audit"]["chains"]].count(True) == 1
        and "SELECT qty" in run.markdown
        and "status <>" not in run.markdown,
        run.markdown,
    )
    check("the fixed N+1 is reported as well", run.everywhere("N+1 orders.id -> shipping_events.order_id"), run.markdown)

    run = w.compare("items events export_users export_products")
    check(
        "a new unbounded SELECT fails, and the known one is not blamed",
        run.code == 2
        and run.report["verdict"] == "FAIL: unbounded SELECT policy violation"
        and [s["sql"] for s in run.report["safety"]["unbounded_selects"]] == ["SELECT id, name FROM products WHERE id <= ?"]
        and run.report["safety"]["unbounded_selects_total"] == 1,
        run.log,
    )
    run = w.compare("items events picked", "--max-n1-chains", "1")
    check("--max-n1-chains counts the new chains only", run.code == 0 and run.report["checks"][0]["observed"] == "1", run.log)
    run = w.compare("items events", "--max-amplification", "1.1", "--max-eliminated-queries", "0")
    check("the other N+1 limits ignore known chains too", run.code == 0, run.log)


def test_new_parent_with_a_long_column_list(w: Workspace) -> None:
    w.write("long_a")
    run = w.compare("long_a")
    check("long query: known on its own", run.code == 0, run.log)
    run = w.compare("long_a long_b")
    chain = run.report["audit"]["chains"][0]
    check(
        "a new N+1 is caught if only the end of a long query differs from a known one",
        run.code == 2 and len(run.report["audit"]["chains"]) == 1 and '"orders"."user_id" = ?' in chain["parent_sql"],
        run.log,
    )
    w.write("long_a long_b")
    check("both are written", len(json.loads(w.file.read_text())["n1_chains"]) == 2)
    check("and then both are known", w.compare("long_a long_b").code == 0)


def test_data_changes(w: Workspace) -> None:
    app = "items events picked export_users"
    w.write(f"{app} --rows 6")
    before = w.file.read_bytes()
    for rows in (4, 20, 45):
        run = w.compare(f"{app} --rows {rows}")
        check(f"known problems stay known with {rows} rows instead of 6", run.code == 0 and "stale_n1_chains" in run.report["baseline"] and not run.report["baseline"]["stale_n1_chains"], run.log)
    w.write(f"{app} --rows 45")
    check("the file does not depend on the number of rows or values", w.file.read_bytes() == before, w.file.read_text())


def test_file_contents(w: Workspace) -> None:
    app = "items events picked long_a long_b export_users export_products"
    w.write(app)
    first = w.file.read_bytes()
    w.write(app)
    check("two runs write the same bytes", w.file.read_bytes() == first)
    w.write(app, "--show-sql-literals")
    check("--show-sql-literals does not change the file", w.file.read_bytes() == first)
    different = [w.write(f"{app} {app} --parallel") for _ in range(5) if w.file.read_bytes() != first]
    check("parallel connections write the same bytes, 5 times", not different and w.file.read_bytes() == first, w.file.read_text())
    text = first.decode()
    check("no private values or comments", not any(p in text for p in PRIVATE), text)
    check("no SQL literals at all", "'" not in text and not re.search(r"(?<![\w.])\d", re.sub(r'"(version|fingerprint)": [^\n]*', "", text).replace("n1_chains", "")), text)
    check("no local paths, times or versions", str(w.folder) not in text and "/" not in text and "127.0.0.1" not in text and not re.search(r"20\d\d-|1\.1\.", text), text)
    check("ends with one newline", text.endswith("}\n") and not text.endswith("\n\n"))
    run = w.compare("items export_users export_products")
    leaks = [p for p in PRIVATE for out in (run.markdown, run.html, run.junit, json.dumps(run.report, ensure_ascii=False), run.log) if p in out]
    check("no private values in the reports or the log", not leaks, leaks)


def test_broken_files_fail_closed(w: Workspace) -> None:
    w.write("items export_users")
    good = w.file.read_text()

    def with_change(change: Any) -> str:
        data = json.loads(good)
        change(data)
        return json.dumps(data)

    broken = {
        "empty": "",
        "not JSON": "hello",
        "cut off": good[: len(good) // 2],
        "merge conflict": good.replace('  "n1_chains"', '<<<<<<< HEAD\n  "n1_chains"'),
        "wrong shape": "[]",
        "no fields": "{}",
        "one list missing": with_change(lambda d: d.pop("n1_chains")),
        "misspelled field": with_change(lambda d: d.update(n1_chain=[])),
        "newer version": with_change(lambda d: d.update(version=2)),
        "edited SQL": with_change(lambda d: d["n1_chains"][0].update(child_sql="select harmless")),
        "edited fingerprint": with_change(lambda d: d["unbounded_selects"][0].update(fingerprint="0" * 64)),
    }
    for name, text in broken.items():
        w.file.write_text(text)
        run = w.compare("items export_users")
        check(f"broken baseline ({name}) -> exit 4, tests not run", run.code == 4 and not run.ran and "baseline error" in run.log, (run.code, run.log))
    w.file.unlink()
    run = w.compare("items")
    check("missing baseline -> exit 4, tests not run, says how to create it", run.code == 4 and not run.ran and "--write-baseline" in run.log, run.log)
    run = w.gate("items", "--baseline", ".")
    check("a folder as baseline -> exit 4", run.code == 4 and not run.ran, run.log)
    run = w.gate("items", "--baseline", "a.json", "--write-baseline", "b.json")
    check("both flags together are refused", run.code != 0 and not run.ran and "cannot be used with" in run.log, run.log)


def test_incomplete_runs_write_nothing(w: Workspace) -> None:
    w.write("items")
    before = w.file.read_bytes()
    run = w.write("items events --exit 7")
    check("failed tests keep their exit code and the old file", run.code == 7 and w.file.read_bytes() == before and "was not written" in run.log, run.log)
    run = w.write("")
    check("no queries -> exit 4, old file kept", run.code == 4 and w.file.read_bytes() == before, run.log)
    run = w.compare("")
    check("no queries with a known baseline -> still exit 4, no stale note", run.code == 4 and "did not fire" not in run.log, run.log)
    run = w.compare("--exit 7")
    check("failed tests -> no stale note", run.code == 7 and "did not fire" not in run.log, run.log)
    run = w.write("", "--allow-zero-queries")
    check("--allow-zero-queries writes an empty baseline", run.code == 0 and json.loads(w.file.read_text()) == {"version": 1, "n1_chains": [], "unbounded_selects": []}, run.log)
    check("an empty baseline suppresses nothing", w.compare("items").code == 2)


def test_stale_entries(w: Workspace) -> None:
    w.write("items events export_users")
    run = w.compare("items")
    check("fixed problems do not fail the run", run.code == 0 and run.report["verdict"] == "PASS", run.log)
    baseline = run.report["baseline"]
    check("stale entries are listed in the JSON report", (len(baseline["stale_n1_chains"]), len(baseline["stale_unbounded_selects"])) == (1, 1), baseline)
    check(
        "stale entries are listed in the other reports and the log",
        run.everywhere("2 baseline entries did not fire")
        and run.everywhere("N+1 orders.id -> shipping_events.order_id")
        and "2 baseline entries did not fire" in run.log,
        run.markdown,
    )
    suite = ElementTree.fromstring(run.junit)
    properties = {p.get("name"): p.get("value") for p in suite.iter("property")}
    check(
        "JUnit: valid, no failures, with counts",
        suite.get("failures") == "0" and [properties[f"baseline_{k}"] for k in ("new", "suppressed", "stale")] == ["0", "1", "2"],
        run.junit,
    )
    run = w.compare("items", "--max-unbounded-rows", "0")
    check("a check that is off does not make its entries stale", not run.report["baseline"]["stale_unbounded_selects"], run.log)


def test_migration_locks_are_never_known(w: Workspace) -> None:
    run = w.write("items lock", "--block-unsafe-ddl")
    check("writing still fails on a migration lock", run.code == 2 and run.report["verdict"] == "FAIL: migration lock policy violation", run.log)
    check("the lock is not in the file", "index" not in w.file.read_text().lower() and len(json.loads(w.file.read_text())["n1_chains"]) == 1)
    run = w.compare("items lock", "--block-unsafe-ddl")
    check("a baseline never suppresses a migration lock", run.code == 2 and run.report["safety"]["unsafe_ddl_total"] == 1, run.log)


def test_action_input(w: Workspace) -> None:
    """Runs the gate step of action.yml the way GitHub does."""
    action = (ROOT / "action.yml").read_text()
    check("both copies of the action are identical", action == (ROOT / "action/action.yml").read_text())
    step = action.split("name: Run tests behind the Rowtrap gate", 1)[1]
    script = re.sub(r"(?m)^ {8}", "", step.split("run: |\n", 1)[1])
    names = dict(re.findall(r"(?m)^ {8}(\w+): \$\{\{ inputs\.([\w-]+) \}\}$", step))
    defaults = {n: d for n, d in re.findall(r'(?ms)^  ([\w-]+):\n    description: [^\n]*\n    required: \w+\n    default: "([^"]*)"', action)}
    check("the action has an optional baseline input", defaults.get("baseline") == "" and "baseline" in names.values(), defaults)

    def run(app: str, baseline: str, binary: str = ROWTRAP, key: str = "", **more: str) -> tuple[int, str]:
        inputs = {**defaults, "upstream": UPSTREAM, "test-command": " ".join([f"'{a}'" for a in APP] + [app]), "baseline": baseline, **more}
        env = {**os.environ, **{var: inputs[name] for var, name in names.items()}, "ROWTRAP": binary, "DATABASE_URL": DATABASE_URL, "ROWTRAP_LICENSE_KEY": key}
        env |= {"ROWTRAP_REPO_PRIVATE": "false", "REPORT_DIR": str(w.folder / "r"), "GITHUB_OUTPUT": str(w.folder / "out"), "GITHUB_STEP_SUMMARY": str(w.folder / "summary")}
        (w.folder / "summary").unlink(missing_ok=True)
        done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], env=env, cwd=w.folder, capture_output=True, text=True, timeout=120)
        summary = w.folder / "summary"
        return done.returncode, summary.read_text() if summary.exists() else done.stderr

    w.write("items")
    code, summary = run("items", ".rowtrap-baseline.json")
    check("action: known problem passes, the summary says so", code == 0 and "Suppressed by .rowtrap-baseline.json: 1" in summary, summary)
    code, summary = run("items events", ".rowtrap-baseline.json")
    check("action: new problem fails", code == 2 and "### New N+1 waterfall chains" in summary, summary)
    code, summary = run("items", "")
    check("action: without the input the file has no effect, and the card says so", code == 2 and "### Baseline" not in summary and "Not used by this run |" in summary, summary)
    code, summary = run("items", ".rowtrap-baseline.json", **{"max-possible-loops": "0"})
    check("action: max-possible-loops reaches the gate", code == 0 and "| `max-possible-loops` | 0 | 0 | pass |" in summary, summary)
    code, summary = run("items", "typo.json")
    check("action: missing file fails", code == 4 and "baseline error" in summary, summary)

    # `version: v1.3.0` still works, but that binary knows only the old name of the licence key.
    for name, version, expected in (("stride", "stride 1.3.0", "unset key"), ("rowtrap", "rowtrap 1.4.0", "key unset")):
        fake = w.folder / name
        fake.write_text(f'#!/bin/sh\n[ "$1" = --version ] && echo "{version}" && exit\necho "${{ROWTRAP_LICENSE_KEY-unset}} ${{STRIDE_LICENSE_KEY-unset}}" >&2\n')
        fake.chmod(0o755)
        _, seen = run("items", "", binary=str(fake), key="key")
        check(f"action: {version} gets the licence key under the name it knows, and only that", seen.strip() == expected, seen)


def main() -> int:
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            with tempfile.TemporaryDirectory(prefix="rowtrap baseline ") as folder:
                test(Workspace(Path(folder)))
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
