#!/usr/bin/env python3
"""Tests the Database Proof Card at the top of ci-gate's Markdown report, with a real binary, a real
PostgreSQL and real git repositories.

    python tests/ci_gate_proof_card_test.py

Uses the database from setup_pg.sh (PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE; never
DATABASE_URL), and ROWTRAP_BIN or target/release/rowtrap. It leaves nothing behind."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests/ci_gate_fixtures"
ROWTRAP = str(Path(os.environ.get("ROWTRAP_BIN", ROOT / "target/release/rowtrap")).resolve())
UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
SERVER = f"{UPSTREAM}/{os.environ.get('PGDATABASE', 'rowtrap')}"
USER = os.environ.get("PGUSER", "postgres")
SCHEMA = "rowtrap_card_test"
NAME = ".rowtrap-baseline.json"
REVIEW = "Review it: every entry hides a finding"
MIGRATIONS = {
    "escalated": ["BEGIN", f"ALTER TABLE {SCHEMA}.t ADD COLUMN b int", f"CREATE INDEX i ON {SCHEMA}.t (a)", "COMMIT"],
    "writes": [f"CREATE INDEX i ON {SCHEMA}.t (a)"],
    "safe": [f"ALTER TABLE {SCHEMA}.t ADD COLUMN b int", f"CREATE INDEX CONCURRENTLY i ON {SCHEMA}.t (a)"],
}
PYTHON = shlex.quote(sys.executable)
N1 = f"{PYTHON} {shlex.quote(str(FIXTURES / 'lazy_n1_test.py'))}"
CLEAN = f"{PYTHON} {shlex.quote(str(FIXTURES / 'eager_test.py'))}"

# Nothing of the caller's git or GitHub settings may change a result.
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "GIT_", "ROWTRAP", "STRIDE"))}
ENV |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "DATABASE_URL": f"postgresql://{USER}@{SERVER}"}
results: list[bool] = []


def check(name: str, passed: object, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"PASS {name}" if passed else f"FAIL {name}   <<< {str(detail)[:1500]}", flush=True)


def migration(kind: str) -> str:
    return f"{PYTHON} {shlex.quote(__file__)} migrate {kind}"


def git(folder: Path, *args: str) -> None:
    identity = ("-c", "user.name=test", "-c", "user.email=test@example.com")
    subprocess.run(["git", *identity, *args], cwd=folder, env=ENV, check=True, capture_output=True)


class Run:
    def __init__(self, folder: Path, command: str, *flags: str, **env: str) -> None:
        with psycopg.connect(ENV["DATABASE_URL"], autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE; CREATE SCHEMA {SCHEMA}; CREATE TABLE {SCHEMA}.t (id int PRIMARY KEY, a int)")
        with tempfile.TemporaryDirectory(prefix="rowtrap card ") as out:
            md, js = Path(out) / "r.md", Path(out) / "r.json"
            done = subprocess.run(
                [ROWTRAP, "ci-gate", "--upstream", UPSTREAM, "--markdown-out", str(md), "--json-out", str(js), *flags, "--", "sh", "-c", command],
                cwd=folder, env={**ENV, **env}, capture_output=True, text=True, timeout=120,
            )  # fmt: skip
            self.code, self.log = done.returncode, done.stderr
            assert md.exists(), done.stderr
            self.markdown, self.json = md.read_text(), json.loads(js.read_text())
        self.top = self.markdown.split("\n\n`sh -c", 1)[0]
        self.card = dict(re.findall(r"(?m)^\| \*\*(.+?)\*\* \| (.*) \|$", self.top))


def repository(folder: Path) -> Path:
    """On a new branch, with a baseline of the N+1 on `main`."""
    folder.mkdir()
    git(folder, "init", "-q", "-b", "main")
    subprocess.run([ROWTRAP, "ci-gate", "--upstream", UPSTREAM, "--write-baseline", NAME, "--", "sh", "-c", N1], cwd=folder, env=ENV, check=True, capture_output=True)
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "baseline")
    git(folder, "switch", "-qc", "feature")
    return folder


def files(folder: Path) -> dict[str, str]:
    """Every file, git's own included."""
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.rglob("*") if p.is_file()}


def test_pass(work: Path) -> None:
    repo = repository(work / "repo")
    before = files(repo)
    run = Run(repo, f"{CLEAN} && {migration('safe')}", "--block-unsafe-ddl", "--baseline", NAME)
    want = {
        "Verdict": "✅ **PASS**", "N+1 chains": "0", "Possible loops": "0", "Unbounded `SELECT`s": "0",
        "Dangerous migration locks": "0", "Baseline": f"✅ Unchanged: `{NAME}`, compared with `main`",
    }  # fmt: skip
    check("PASS: a clean card", run.code == 0 and want.items() <= run.card.items(), run.markdown)
    audit = run.json["audit"]
    numbers = str(audit["intercepted_queries"]), f"{audit['projected_queries']} ({audit['queries_eliminated']} eliminable)"
    check("PASS: the numbers are those of the JSON report", (run.card["Queries tapped"], run.card["Projected queries"]) == numbers, run.top)
    version = run.json["audit"]["rowtrap_version"]
    check("PASS: verdict, version and card come first", run.markdown.startswith(f"## ✅ Rowtrap Gate: PASS\n\n| Database Proof Card | Rowtrap {version} |\n|---|---|\n| **Verdict** |"), run.top)
    check("the repository is only read, git's own files included", files(repo) == before)


def test_fail(work: Path) -> None:
    repo = repository(work / "repo")
    (repo / NAME).write_text(json.dumps({"version": 1, "n1_chains": [], "unbounded_selects": []}) + "\n")
    run = Run(repo, f"{N1} && {migration('escalated')}", "--block-unsafe-ddl", "--baseline", NAME)
    want = {
        "Verdict": "❌ **FAIL** (exit code 2)", "N+1 chains": "❌ 1",
        "Dangerous migration locks": "❌ **1 blocking reads and writes** (`ACCESS EXCLUSIVE`, held from earlier in the transaction)",
        "Baseline": f"⚠️ **Modified in working tree**: `{NAME}` differs from the last commit. {REVIEW}",
    }  # fmt: skip
    check("FAIL: N+1, escalated lock and changed baseline", run.code == 2 and want.items() <= run.card.items(), run.markdown)
    for part in ("| Policy | Limit | Observed | Result |", "### Baseline", "### Waste summary", "### New N+1 waterfall chains", "### Dangerous migration locks", "both reads and writes on", "Rowtrap sees the statements, not how many rows"):
        check(f"FAIL: the details still have: {part}", part in run.markdown, run.markdown)
    run = Run(repo, migration("writes"), "--block-unsafe-ddl")
    check("a plain CREATE INDEX blocks writes only", run.card["Dangerous migration locks"] == "❌ 1 blocking writes only", run.top)
    run = Run(repo, migration("escalated"))
    run_failed = Run(repo, "exit 3", "--block-unsafe-ddl")
    check(
        "a command that fails before its first query has no clean rows",
        run_failed.code == 3 and [run_failed.card[k] for k in ("N+1 chains", "Dangerous migration locks")] == ["Not checked"] * 2 and "(exit code 3): the tests failed" in run_failed.card["Verdict"],
        run_failed.top,
    )
    check("a check that is off is not shown as 0", run.code == 0 and run.card["Dangerous migration locks"] == "Not checked", run.top)


def test_baseline_changes(work: Path) -> None:
    repo = repository(work / "repo")
    known = (repo / NAME).read_text()

    def row(*flags: str, **env: str) -> tuple[int, str, str]:
        run = Run(repo, N1, *(flags or ("--baseline", NAME)), **env)
        return run.code, run.card["Baseline"], run.card["N+1 chains"]

    check("a known N+1 passes and is named", row() == (0, f"✅ Unchanged: `{NAME}`, compared with `main`", "0 new, 1 in the baseline"), row())
    (repo / NAME).write_text(known.replace('"version": 1', '"version":  1'))
    changed = f"⚠️ **Modified in working tree**: `{NAME}` differs from the last commit. {REVIEW}"
    check("an uncommitted change is flagged, and never changes the verdict", row()[:2] == (0, changed), row())
    git(repo, "commit", "-qam", "quietly")
    changed = f"⚠️ **Modified in this branch's diff**: `{NAME}` differs from `main`. {REVIEW}"
    check("a change committed on the branch is flagged", row()[:2] == (0, changed), row())
    unused = f"⚠️ **Modified in this branch's diff**: `{NAME}` differs from `main`. Not used by this run"
    check("a baseline that this run did not use is named", row("--max-n1-chains", "0")[:2] == (2, unused), row("--max-n1-chains", "0"))
    git(repo, "mv", NAME, "other.json")
    git(repo, "commit", "-qm", "rename")
    check("no baseline", row("--max-n1-chains", "0")[:2] == (2, "No baseline configured"))
    written = row("--write-baseline", NAME)
    check("--write-baseline says so", written[:2] == (0, f"Written by this run: `{NAME}`. Review it before you commit it"), written)
    new = f"⚠️ **Modified in working tree**: `{NAME}` is not committed. {REVIEW}"
    check("a file that git does not know is flagged", row()[:2] == (0, new), row())


def test_pull_request(work: Path) -> None:
    """What actions/checkout leaves behind for a pull request that changes the baseline."""
    repo = repository(work / "repo")
    (repo / NAME).write_text((repo / NAME).read_text().replace('"version": 1', '"version":  1'))
    git(repo, "commit", "-qam", "quietly")
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "feature")
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, env=ENV, check=True, capture_output=True, text=True).stdout.strip()
    env = {"GITHUB_BASE_REF": "main", "GITHUB_REF": "refs/pull/7/merge", "GITHUB_SHA": sha}
    for depth, want in (("1", "Not compared with the base branch"), ("2", "⚠️ **Modified in this branch's diff**")):
        clone = work / f"depth{depth}"
        clone.mkdir()
        git(clone, "init", "-q")
        git(clone, "fetch", "-q", "--depth", depth, f"file://{repo}", f"{sha}:refs/remotes/pull/7/merge")
        git(clone, "checkout", "-q", "refs/remotes/pull/7/merge")
        run = Run(clone, N1, "--baseline", NAME, **env)
        check(f"pull request, fetch-depth {depth}: {want}", run.code == 0 and want in run.card["Baseline"] and "✅" not in run.card["Baseline"], run.card)


def test_without_git(work: Path) -> None:
    folder = work / "plain"
    folder.mkdir()
    shutil.copy(repository(work / "repo") / NAME, folder)
    expected = 0, f"`{NAME}` (no git information)"
    run = Run(folder, N1, "--baseline", NAME)
    check("outside a repository the run does not fail", (run.code, run.card["Baseline"]) == expected and "git" not in run.log, run.log)
    tools = work / "bin"
    tools.mkdir()
    for tool in ("sh",):
        (tools / tool).symlink_to(shutil.which(tool) or "")
    run = Run(work / "repo", N1, "--baseline", NAME, PATH=str(tools))
    check("without git the run does not fail", (run.code, run.card["Baseline"]) == expected and "git" not in run.log, run.log)


def test_nothing_secret(work: Path) -> None:
    # Only on the command line: where the server checks passwords, as in CI, nobody can log in with it.
    url = f"postgresql://{USER}:s3cret-pw@{SERVER}"
    repo = repository(work / "repo")
    run = Run(repo, f"DATABASE_URL_COPY={url} {N1}")
    check("no password in the card or below it", run.code == 2 and "s3cret-pw" not in run.markdown and "DATABASE_URL_COPY" in run.markdown, run.markdown)


def main() -> int:
    if sys.argv[1:2] == ["migrate"]:
        with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
            for sql in MIGRATIONS[sys.argv[2]]:
                conn.execute(sql)
        return 0
    try:
        for name, test in list(globals().items()):
            if name.startswith("test_"):
                with tempfile.TemporaryDirectory(prefix="rowtrap card ") as folder:
                    test(Path(folder))
    finally:
        with psycopg.connect(ENV["DATABASE_URL"], autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
