#!/usr/bin/env python3
"""Tests `base-migrate-command` of the GitHub Action, on an empty PostgreSQL database.

    python tests/ci_gate_base_migrate_test.py

Runs the steps of action.yml the way GitHub does, in clones of a small repository with a migration
tool. Its old migrations take dangerous locks, as the history of any real project does. The gate has
to ignore those and catch the ones that the pull request adds.

Uses the server from setup_pg.sh (PGHOST, PGPORT, PGUSER, PGPASSWORD; never DATABASE_URL), and
ROWTRAP_BIN or target/release/rowtrap. Creates a database for each run and drops it again."""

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
ROWTRAP = str(Path(os.environ.get("ROWTRAP_BIN", ROOT / "target/release/rowtrap")).resolve())
UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
SERVER = f"postgresql://{os.environ.get('PGUSER', 'postgres')}@{UPSTREAM}"
DATABASE = "rowtrap_base_test"

# Applies the files in migrations/ that the database does not have yet, each in a transaction. Like
# Alembic, it stops if the database has one that the code does not know.
MIGRATE = '''
import os, pathlib, psycopg
files = sorted(pathlib.Path("migrations").glob("*.sql"))
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY)")
    done = {name for (name,) in conn.execute("SELECT name FROM schema_migrations")}
    unknown = done - {f.name for f in files}
    if unknown:
        raise SystemExit(f"unknown migrations: {unknown}")
    for f in files:
        if f.name not in done:
            conn.execute("BEGIN")
            conn.execute(f.read_text())
            conn.execute("INSERT INTO schema_migrations VALUES (%s)", (f.name,))
            conn.execute("COMMIT")
            print("applied", f.name)
'''
BASE = {
    "migrate.py": MIGRATE,
    "migrations/001_users.sql": "CREATE TABLE users (id int PRIMARY KEY, email text)",
    # Dangerous when they were new. Now they are history.
    "migrations/002_index.sql": "CREATE INDEX users_email ON users (email)",
    "migrations/003_not_null.sql": "ALTER TABLE users ALTER COLUMN email SET NOT NULL",
}
INDEX = {"migrations/004_index.sql": "CREATE INDEX users_id_email ON users (id, email)"}
NOT_NULL = {"migrations/004_name.sql": "ALTER TABLE users ADD COLUMN name text", "migrations/005_name.sql": "ALTER TABLE users ALTER name SET NOT NULL"}
SAFE = {"migrations/004_name.sql": "ALTER TABLE users ADD COLUMN name text"}
NEW_TABLE = {"migrations/004_orders.sql": "CREATE TABLE orders (id int)", "migrations/005_orders.sql": "CREATE INDEX orders_id ON orders (id)"}
LATER_ON_MAIN = {"migrations/009_later.sql": "ALTER TABLE users ADD COLUMN later int"}

results: list[bool] = []


def check(name: str, passed: object, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"PASS {name}" if passed else f"FAIL {name}   <<< {str(detail)[-3000:]}", flush=True)


def git(folder: Path, *args: str) -> str:
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"]
    done = subprocess.run(["git", *identity, *args], cwd=folder, capture_output=True, text=True)
    assert done.returncode == 0, (args, done.stderr)
    return done.stdout.strip()


def commit(folder: Path, files: dict[str, str]) -> str:
    for name, text in files.items():
        (folder / name).parent.mkdir(exist_ok=True)
        (folder / name).write_text(text)
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "change")
    return git(folder, "rev-parse", "HEAD")


class Action:
    """The parts of action.yml that this test needs, read from the file itself."""

    def __init__(self) -> None:
        self.text = (ROOT / "action.yml").read_text()
        pattern = r'(?m)^  ([\w-]+):\n    description: [^\n]*\n    required: \w+\n    default: "([^"]*)"'
        self.defaults = dict(re.findall(pattern, self.text))

    def step(self, name: str) -> tuple[dict[str, str], str]:
        """Which input each variable gets, and the script."""
        step = self.text.split(f"- name: {name}\n", 1)[1].split("\n    - name: ", 1)[0]
        env, script = step.split("run: |\n", 1)
        return dict(re.findall(r"(?m)^ {8}(\w+): \$\{\{ inputs\.([\w-]+) \}\}$", env)), re.sub(r"(?m)^ {8}", "", script)


class Run:
    """Both steps of the action, in a checkout, on an empty database."""

    def __init__(self, action: Action, checkout: Path, event: dict[str, str], **inputs: str) -> None:
        with psycopg.connect(f"{SERVER}/postgres", autocommit=True) as conn:
            conn.execute(f"DROP DATABASE IF EXISTS {DATABASE} WITH (FORCE)")
            conn.execute(f"CREATE DATABASE {DATABASE}")
        given = {**action.defaults, "upstream": UPSTREAM, "test-command": f"{sys.executable} migrate.py"}
        given |= {name.replace("_", "-"): value for name, value in inputs.items()}
        assert given.keys() == action.defaults.keys() | {"upstream", "test-command"}, given.keys() ^ action.defaults.keys()
        self.log, self.gated = "", False
        with tempfile.TemporaryDirectory(prefix="rowtrap runner ") as folder:
            temp = Path(folder)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "ROWTRAP", "STRIDE"))}
            env |= {"DATABASE_URL": f"{SERVER}/{DATABASE}", "RUNNER_TEMP": folder, "GITHUB_WORKSPACE": str(checkout), "GITHUB_OUTPUT": str(temp / "out")}
            env |= {"GITHUB_STEP_SUMMARY": str(temp / "summary"), "GIT_CONFIG_GLOBAL": "/dev/null", **event}
            for name in ("Migrate the database to the base branch", "Run tests behind the Rowtrap gate"):
                variables, script = action.step(name)
                if name.startswith("Migrate") and not given["base-migrate-command"]:
                    continue
                self.gated = name.startswith("Run")
                step_env = env | {var: given[wanted] for var, wanted in variables.items()}
                if self.gated:
                    step_env |= {"ROWTRAP": ROWTRAP, "ROWTRAP_REPO_PRIVATE": "false"}
                done = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script], env=step_env, cwd=checkout, capture_output=True, text=True, timeout=120)
                self.code, self.log = done.returncode, self.log + done.stdout + done.stderr
                if self.code:
                    break
            report = temp / "rowtrap-n1/n1-report.json"
            self.safety: dict[str, Any] = json.loads(report.read_text())["safety"] if report.exists() else {}
            self.outputs = dict(line.split("=", 1) for line in (temp / "out").read_text().splitlines()) if (temp / "out").exists() else {}
            self.summary = (temp / "summary").read_text() if (temp / "summary").exists() else ""
            self.left = [p.name for p in temp.glob("rowtrap-base.*")]
        self.left += git(checkout, "worktree", "list").splitlines()[1:] + git(checkout, "status", "--porcelain").splitlines()

    @property
    def found(self) -> list[str]:
        return [d["sql"] for d in self.safety.get("unsafe_ddl", [])]


class Repository:
    """What GitHub has: `main`, a pull request, and the merge of the two that it makes for CI."""

    def __init__(self, folder: Path, change: dict[str, str]) -> None:
        self.origin = folder / "origin"
        self.origin.mkdir()
        git(self.origin, "init", "-q")
        self.start = commit(self.origin, BASE)
        git(self.origin, "checkout", "-qb", "feature")
        self.head = commit(self.origin, change)
        git(self.origin, "checkout", "-q", "main")
        git(self.origin, "checkout", "-q", "--detach")
        git(self.origin, "merge", "-q", "--no-ff", "-m", "merge", "feature")
        self.merge = git(self.origin, "rev-parse", "HEAD")
        git(self.origin, "update-ref", "refs/pull/1/merge", self.merge)
        # Somebody merges another migration before CI starts.
        git(self.origin, "checkout", "-q", "main")
        self.main = commit(self.origin, LATER_ON_MAIN)
        self.folder, self.clones = folder, 0
        self.pull_request = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "main", "GITHUB_SHA": self.merge}

    def checkout(self, commit: str, depth: int = 1) -> Path:
        """Like actions/checkout: one commit, and no branch. `depth` 0 is everything."""
        self.clones += 1
        clone = self.folder / f"clone{self.clones}"
        clone.mkdir()
        git(clone, "init", "-q")
        git(clone, "remote", "add", "origin", f"file://{self.origin}")
        limit = [f"--depth={depth}"] if depth else ["+refs/heads/*:refs/remotes/origin/*"]
        git(clone, "fetch", "-q", "--no-tags", *limit[:1 if depth else 0], "origin", *([] if depth else limit), commit)
        git(clone, "checkout", "-q", "--detach", commit)
        return clone


def main() -> int:
    action = Action()
    migrate = f"{sys.executable} migrate.py"
    with tempfile.TemporaryDirectory(prefix="rowtrap-base-test-") as tmp:

        def repository(change: dict[str, str]) -> Repository:
            folder = Path(tempfile.mkdtemp(dir=tmp))
            return Repository(folder, change)

        index = repository(INDEX)
        try:
            # The trap: a fresh database, every migration behind the gate.
            clone = index.checkout(index.merge)
            run = Run(action, clone, index.pull_request, block_unsafe_ddl="true")
            check("without it, the dangerous index passes on a fresh database", run.code == 0 and not run.found, run.log)
            warned = "WARNING: No existing table was checked." in run.log and "> [!WARNING]\n> No existing table was checked." in run.summary
            check("  but the log and the summary warn about it", warned, run.log + run.summary)
            run = Run(action, clone, index.pull_request, block_unsafe_ddl="true", fail_on_all_exempt_ddl="true")
            check("  and fail-on-all-exempt-ddl makes it exit 4", run.code == 4 and run.outputs["exit-code"] == "4", run.log)

            # The same pull request with base-migrate-command.
            run = Run(action, clone, index.pull_request, base_migrate_command=migrate)
            check("with it, the new CREATE INDEX fails the build", run.code == 2 and run.found == [INDEX["migrations/004_index.sql"]], run.log)
            check("  and is the only finding: the old migrations ran outside the gate", "applied 003_not_null.sql" in run.log.split("rowtrap ci-gate:")[0] and run.safety["ddl_on_new_tables"] == 0, run.log)
            check("  the base is the one that GitHub merged with, not the newer main", index.start in run.log and "009_later" not in run.log, run.log)
            check("  nothing is left behind", run.left == [], run.left)

            change = repository(NOT_NULL)
            run = Run(action, change.checkout(change.merge), change.pull_request, base_migrate_command=migrate)
            check("a new SET NOT NULL fails the build", run.code == 2 and run.found == [NOT_NULL["migrations/005_name.sql"]], run.log)
            run = Run(action, change.checkout(change.merge), change.pull_request, base_migrate_command=migrate, require_lock_timeout="true")
            rules = sorted(d["rule"] for d in run.safety["unsafe_ddl"])
            check("  require-lock-timeout reaches the gate", rules == ["ddl-without-lock-timeout"] * 2 + ["set-not-null"], run.log)

            change = repository(SAFE)
            run = Run(action, change.checkout(change.merge), change.pull_request, base_migrate_command=migrate, fail_on_all_exempt_ddl="true")
            check("a safe migration passes, without a warning", run.code == 0 and "WARNING" not in run.log, run.log)
            change = repository(NEW_TABLE)
            run = Run(action, change.checkout(change.merge), change.pull_request, base_migrate_command=migrate)
            check("a change with only new tables passes, with the warning", run.code == 0 and "WARNING: No existing table" in run.log, run.log)

            # Other ways to check out and to start the workflow.
            for name, depth in (("one commit", 1), ("two commits", 2), ("the whole history", 0)):
                clone = index.checkout(index.merge, depth)
                run = Run(action, clone, index.pull_request, base_migrate_command=migrate)
                check(f"fetch-depth for {name}: found", run.code == 2 and len(run.found) == 1 and index.start in run.log, run.log)
                shallow = git(clone, "rev-parse", "--is-shallow-repository") == "true"
                check("  and the clone is as deep as before", shallow == (depth != 0))
            push = {"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": index.head}
            for name, event in (("the head of the pull request", index.pull_request), ("a push to a branch", push)):
                run = Run(action, index.checkout(index.head, 0), event, base_migrate_command=migrate)
                check(f"{name}: compared with where the branch started", run.code == 2 and len(run.found) == 1 and index.start in run.log, run.log)
            run = Run(action, index.checkout(index.head), push, base_migrate_command=migrate)
            check("a shallow push falls back to the newest main, and says what to change", run.code == 1 and "unknown migrations" in run.log and "fetch-depth: 0" in run.log, run.log)
            run = Run(action, index.checkout(index.head), push, base_migrate_command=migrate, base_ref=index.start)
            check("  base-ref takes a commit", run.code == 2 and len(run.found) == 1, run.log)
            run = Run(action, index.checkout(index.head, 0), push, base_migrate_command=migrate, base_ref="origin/main")
            check("  or a branch, with or without origin/", run.code == 2 and len(run.found) == 1, run.log)
            run = Run(action, index.checkout(index.main), {"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": index.main}, base_migrate_command=migrate)
            check("a push to main: nothing is new, and it says so", run.code == 0 and "::warning::This commit is part of main already" in run.log, run.log)

            # What can go wrong stops before the gate, which would otherwise report on the wrong schema.
            for name, event, inputs, message in (
                ("a failing command", index.pull_request, {"base_migrate_command": "echo no such tool >&2; exit 127"}, "::error::base-migrate-command failed with exit code 127 on main"),
                ("an unknown base-ref", index.pull_request, {"base_migrate_command": migrate, "base_ref": "nope"}, "::error::Could not find nope. Set base-ref"),
            ):
                run = Run(action, index.checkout(index.merge), event, **inputs)
                check(f"{name}: exit 4 before the gate starts", run.code == 4 and message in run.log and not run.gated and run.outputs == {"exit-code": "4"}, run.log)
                check("  nothing is left behind", run.left == [], run.left)
            check("the exit-code output covers both steps", "steps.gate.outputs.exit-code || steps.base.outputs.exit-code" in action.text)
            step = action.text.split("- name: Migrate the database to the base branch\n", 1)[1].split("- name:", 1)[0]
            check("the base branch's code does not get the licence key", "license" not in step and "LICENSE" not in step)
        finally:
            with psycopg.connect(f"{SERVER}/postgres", autocommit=True) as conn:
                conn.execute(f"DROP DATABASE IF EXISTS {DATABASE} WITH (FORCE)")
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
