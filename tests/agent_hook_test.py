#!/usr/bin/env python3
"""Tests scripts/agent-hook.sh, and the commands written in skills/stride-gate/SKILL.md.

Run it with ./scripts/test-agent-hook.sh. Every check starts the real hook the way Claude Code or
Cursor does, with a real stride binary and a real PostgreSQL. All files go in temporary folders."""

from __future__ import annotations

import json
import os
import pty
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parent.parent
HOOK = str(ROOT / "scripts/agent-hook.sh")
FIXTURES = ROOT / "tests/ci_gate_fixtures"
STRIDE = os.environ.get("STRIDE_BIN", str(ROOT / "target/release/stride"))
BASH = os.environ.get("HOOK_BASH", "/bin/bash")
PYTHON = sys.executable

UPSTREAM = f"{os.environ.get('PGHOST', '127.0.0.1')}:{os.environ.get('PGPORT', '5432')}"
DATABASE_URL = f"postgresql://{os.environ.get('PGUSER', 'postgres')}@{UPSTREAM}/{os.environ.get('PGDATABASE', 'stride')}"

# Spaces in every path, on purpose.
WORK = Path(tempfile.mkdtemp(prefix="agent hook "))
BIN, TMP, CALLS = WORK / "bin", WORK / "tmp", WORK / "calls"

RERUN = "re-run stride ci-gate with your test command (do not invoke agent-hook.sh directly)"
HELP = "run: stride ci-gate -- your test command"
CHAIN = "orders.id -> order_items.order_id"

LAZY = (PYTHON, str(FIXTURES / "lazy_n1_test.py"))
EAGER = (PYTHON, str(FIXTURES / "eager_test.py"))
# Leaves a mark when the hook starts the test command, then runs it.
SPY = ("sh", "-c", 'echo ran >> "$CALLS"; exec "$0" "$1"', PYTHON)
SPY_LAZY, SPY_EAGER = (*SPY, LAZY[1]), (*SPY, EAGER[1])

results: list[bool] = []


# --- helpers ---------------------------------------------------------------------------------


def check(name: str, passed: object, detail: object = "") -> None:
    results.append(bool(passed))
    print(f"PASS {name}" if passed else f"FAIL {name}   <<< {str(detail)[:600]}", flush=True)


def git(folder: Path, *args: str) -> None:
    identity = ("-c", "user.name=test", "-c", "user.email=test@example.com")
    subprocess.run(["git", *identity, *args], cwd=folder, check=True, capture_output=True)


def write(folder: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)


def project(files: dict[str, str]) -> Path:
    """A repository with one commit, and `files` as uncommitted changes."""
    folder = Path(tempfile.mkdtemp(prefix="project ", dir=WORK))
    git(folder, "init", "-q")
    write(folder, {"README.md": "x\n", ".gitignore": "*.pyc\n"})
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "init")
    write(folder, files)
    return folder


def claude(active: bool = False, **extra: object) -> str:
    """Claude Code's Stop payload. The message holds text that must not be read as anything else."""
    return json.dumps(
        {
            "session_id": "abc123",
            "transcript_path": "/x/t.jsonl",
            "cwd": "/x",
            "permission_mode": "default",
            "hook_event_name": "Stop",
            "stop_hook_active": active,
            "last_assistant_message": 'Done. I set "loop_count": 9 in config; `rm -rf` $(id)',
            "background_tasks": [],
            "session_crons": [],
            **extra,
        },
        indent=2,
    )


def cursor(loop_count: int = 0, status: str = "completed") -> str:
    """Cursor's stop payload."""
    return json.dumps(
        {
            "conversation_id": "c",
            "generation_id": "g",
            "model": "m",
            "hook_event_name": "stop",
            "cursor_version": "3",
            "workspace_roots": ["/x"],
            "status": status,
            "loop_count": loop_count,
        }
    )


def hook_env(folder: Path, **extra: str) -> dict[str, str]:
    env = {
        "PATH": f"{BIN}:{os.environ['PATH']}",
        "HOME": str(WORK),
        "TMPDIR": str(TMP),
        "DATABASE_URL": DATABASE_URL,
        "CLAUDE_PROJECT_DIR": str(folder),
        "CALLS": str(CALLS),
    }
    if "PGPASSWORD" in os.environ:
        env["PGPASSWORD"] = os.environ["PGPASSWORD"]
    if UPSTREAM != "127.0.0.1:5432":
        env["STRIDE_UPSTREAM"] = UPSTREAM
    return {**env, **extra}


class Run:
    """One finished run of the hook."""

    def __init__(self, folder: Path, payload: str, *command: str, **env: str) -> None:
        started = time.monotonic()
        done = subprocess.run(
            [BASH, HOOK, *command],
            input=payload,
            cwd=folder,
            env=hook_env(folder, **env),
            capture_output=True,
            text=True,
            timeout=90,
        )
        self.seconds = time.monotonic() - started
        self.code, self.out, self.err = done.returncode, done.stdout, done.stderr
        self.all = self.out + self.err

    @property
    def reply(self) -> dict[str, str]:
        return json.loads(self.out)

    @property
    def silent_pass(self) -> bool:
        return self.code == 0 and self.all == ""

    @property
    def one_line(self) -> bool:
        """One message for the user, and no bash error such as `line 12: ...`."""
        return self.err.count("\n") == 1 and "line " not in self.err

    def __str__(self) -> str:
        return f"exit {self.code} in {self.seconds:.1f}s: {self.all}"


def tests_ran() -> bool:
    ran = CALLS.exists()
    CALLS.unlink(missing_ok=True)
    return ran


def no_temp_files() -> bool:
    return not any(TMP.iterdir())


def path_without(missing: str) -> str:
    """A PATH with only the tools the hook needs, minus one."""
    folder = Path(tempfile.mkdtemp(dir=WORK))
    for tool in ("bash", "sh", "git", "cat", "grep", "mktemp", "rm", "env", "jq", "stride", "python"):
        found = BIN / tool if (BIN / tool).exists() else shutil.which(tool)
        if tool != missing and found:
            (folder / tool).symlink_to(found)
    return str(folder)


def set_up_migration_fixture() -> None:
    env = {**os.environ, "DATABASE_URL": DATABASE_URL}
    subprocess.run([PYTHON, str(FIXTURES / "migration_test.py"), "setup"], check=True, env=env)


# --- the skill: run its commands and check the fields it names -------------------------------


def test_skill() -> None:
    folder = Path(tempfile.mkdtemp(prefix="stride-skill-"))
    try:
        run_skill_checks(folder / "report.json")
    finally:
        shutil.rmtree(folder)


def run_skill_checks(report: Path) -> None:
    text = (ROOT / "skills/stride-gate/SKILL.md").read_text()
    local = text.replace("/tmp/stride-agent/report.json", str(report)).replace("127.0.0.1:5432", UPSTREAM)
    run_gate, read_result, _, read_findings = re.findall(r"```bash\n(.*?)```", local, re.S)

    def shell(script: str) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PATH": f"{BIN}:{os.environ['PATH']}", "DATABASE_URL": DATABASE_URL}
        env.pop("STRIDE_LICENSE_KEY", None)
        return subprocess.run([BASH, "-c", script], env=env, cwd=ROOT, capture_output=True, text=True)

    def gate(command: str, flags: str = "") -> int:
        script = run_gate.replace("-- pytest -q", f"-- {command}").replace("ci-gate ", f"ci-gate {flags}")
        return int(re.findall(r"exit (\d+)", shell(script).stdout)[-1])

    report.write_text('{"stale": 1}')
    code = gate("no-such-command")
    check("skill: a command that cannot start leaves no stale report", code == 4 and not report.exists(), code)

    for name, command, exit_code, test_exit_code in (
        ("N+1", "python tests/ci_gate_fixtures/lazy_n1_test.py", 2, 0),
        ("clean", "python tests/ci_gate_fixtures/eager_test.py", 0, 0),
        ("0 queries", "true", 4, 0),
        ("tests exit 2 themselves", "sh -c 'exit 2'", 2, 2),
    ):
        code = gate(command)
        result = json.loads(shell(read_result).stdout)
        verdict = result.pop("verdict", None)
        want = {"exit_code": exit_code, "test_exit_code": test_exit_code, "tap_bypassed": exit_code == 4}
        check(
            f"skill, steps 1 and 2: {name} -> exit {exit_code}, test_exit_code {test_exit_code}",
            code == exit_code and result == want and verdict,
            (code, result, verdict),
        )

    reports = {}
    for name, command, flags in (
        ("chains", "lazy_n1_test.py", ""),
        ("unbounded", "unbounded_select_test.py", ""),
        ("ddl", "migration_test.py unsafe", "--block-unsafe-ddl "),
    ):
        if name == "ddl":
            set_up_migration_fixture()
        gate(f"python tests/ci_gate_fixtures/{command}", flags)
        reports[name] = json.loads(report.read_text())
        found = shell(read_findings)
        check(
            f"skill, step 3: finds {name} in a real report, with no nulls",
            "null" not in found.stdout and json.loads(found.stdout)[name],
            found.stdout + found.stderr,
        )

    findings = {
        "chains": reports["chains"]["audit"]["chains"][0],
        "unbounded": reports["unbounded"]["safety"]["unbounded_selects"][0],
        "ddl": reports["ddl"]["safety"]["unsafe_ddl"][0],
    }
    fields = {
        "chains": {"join_key", "parent_sql", "child_sql_example", "observed_child_queries"},
        "unbounded": {"sql", "max_rows"},
        "ddl": {"sql", "lock_risk", "fix"},
    }
    check(
        "skill: every field it names is in a real report",
        all(fields[name] <= findings[name].keys() for name in fields),
        {name: list(findings[name]) for name in findings},
    )
    not_fields = {"stride", "jq", "true", "select_related", "prefetch_related", "selectinload", "joinedload"}
    not_fields |= {"includes", "include"}
    named = set(re.findall(r"`([a-z_]+)`", text)) - not_fields
    keys = set(re.findall(r'"([a-z0-9_]+)":', json.dumps(reports)))
    check("skill: no invented field names", named <= keys, named - keys)
    options = subprocess.run([STRIDE, "ci-gate", "--help"], capture_output=True, text=True).stdout
    flags_named = set(re.findall(r"--[a-z][a-z0-9-]+", text))
    check("skill: every flag it names exists", all(flag in options for flag in flags_named), flags_named)


# --- Claude Code -----------------------------------------------------------------------------


def test_claude(changed: Path, docs_only: Path) -> None:
    run = Run(changed, claude(), *LAZY)
    check(
        "N+1 -> exit 2, with the finding and what to do",
        run.code == 2
        and run.out == ""
        and all(part in run.err for part in (CHAIN, "50 child queries", "eager-load"))
        and f"Fix the cause in the code, then {RERUN} until it exits 0." in run.err,
        run,
    )
    check(
        "Claude Code cannot mistake the finding for a missing script",
        not re.search("no such file|can't open", run.err, re.I),
        run,
    )
    check("the temporary report is deleted", no_temp_files(), list(TMP.iterdir()))

    run = Run(changed, claude(True), *SPY_LAZY)
    check("stop_hook_active is true -> silent pass, tests not run", run.silent_pass and not tests_ran(), run)
    run = Run(docs_only, claude(), *SPY_LAZY, DATABASE_URL="postgresql://127.0.0.1:1/none")
    check(
        "only README.md changed -> silent pass in under 2s, tests not run, no PostgreSQL needed",
        run.silent_pass and not tests_ran() and run.seconds < 2,
        run,
    )
    run = Run(changed, claude(), *EAGER)
    check("clean tests -> silent pass", run.silent_pass, run)

    for tool, message in (
        ("stride", "The stride command was not found. Install it from https://"),
        ("jq", "jq is not installed. Install it with"),
    ):
        run = Run(changed, claude(), *LAZY, PATH=path_without(tool))
        check(f"{tool} missing -> exit 1, one clear line", run.code == 1 and message in run.err and run.one_line, run)
        run = Run(docs_only, claude(), *LAZY, PATH=path_without(tool))
        check(f"{tool} missing, only README.md changed -> still a silent pass", run.silent_pass, run)

    run = Run(changed, claude())
    check("no test command -> exit 1, says so", run.code == 1 and "No test command" in run.err, run)
    run = Run(changed, claude(), "true")
    check(
        "0 queries -> exit 2, 'not a pass'",
        run.code == 2 and all(part in run.err for part in ("not a pass", RERUN, "DB_PORT=$STRIDE_PORT")),
        run,
    )
    run = Run(changed, claude(), "sh", "-c", "echo SECRET_FROM_TEST; exit 2")
    check(
        "the tests' own exit 2 is not reported as a violation, and their output is not shown",
        run.code == 1
        and "test command failed (exit 2)" in run.err
        and RERUN in run.err
        and "SECRET_FROM_TEST" not in run.all,
        run,
    )
    run = Run(changed, claude(), "no-such-command")
    check("unknown test command -> exit 1, says so", run.code == 1 and "without a report" in run.err, run)
    for payload in (" ", "not json", "[]", '{"stop_hook_active":'):
        run = Run(changed, payload, *EAGER)
        check(
            f"bad input {payload!r} -> exit 1, one clear line",
            run.code == 1 and "not a JSON object" in run.err and run.err.count("\n") == 1,
            run,
        )

    set_up_migration_fixture()
    run = Run(changed, claude(), PYTHON, str(FIXTURES / "migration_test.py"), "unsafe", STRIDE_BLOCK_UNSAFE_DDL="1")
    check(
        "STRIDE_BLOCK_UNSAFE_DDL=1 reports migration locks",
        run.code == 2 and run.err.count("- Migration lock:") == 5 and "CONCURRENTLY" in run.err,
        run,
    )
    run = Run(changed, claude(), PYTHON, str(FIXTURES / "unbounded_select_test.py"))
    check("unbounded SELECT reported", run.code == 2 and "returned 1050 rows" in run.err, run)

    run = Run(changed, claude(), *LAZY, STRIDE_UPSTREAM=UPSTREAM)
    check("STRIDE_UPSTREAM right -> works", run.code == 2 and CHAIN in run.err, run)
    run = Run(changed, claude(), *LAZY, STRIDE_UPSTREAM="127.0.0.1:1")
    check("STRIDE_UPSTREAM wrong -> never a pass", run.code == 1 and "test command failed" in run.err, run)
    run = Run(changed, claude(), *LAZY, STRIDE_UPSTREAM="x; touch PWNED")
    check("hostile STRIDE_UPSTREAM is not executed", run.code == 1 and not (changed / "PWNED").exists(), run)


# --- started by hand, with no hook input -----------------------------------------------------


def test_no_input(changed: Path) -> None:
    def start(stdin: int) -> tuple[bool, float, object]:
        """Starts the hook and leaves stdin alone. It must end by itself."""
        started = time.monotonic()
        process = subprocess.Popen(
            [BASH, HOOK, *SPY_LAZY],
            stdin=stdin,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            cwd=changed,
            env=hook_env(changed),
            text=True,
        )
        try:
            code = process.wait(20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            return False, 0, "still running after 20s"
        seconds = time.monotonic() - started
        err = process.stderr.read()
        helped = code == 1 and HELP in err and err.count("\n") == 1 and "line " not in err and not tests_ran()
        return helped, seconds, (code, seconds, err)

    helped, seconds, detail = start(subprocess.PIPE)
    check("stdin open but silent -> help after about 2s, no hang", helped and 1.5 < seconds < 5, detail)
    helped, seconds, detail = start(subprocess.DEVNULL)
    check("stdin empty -> help at once", helped and seconds < 1.5, detail)
    controller, terminal = pty.openpty()
    helped, seconds, detail = start(terminal)
    os.close(controller)
    os.close(terminal)
    check("stdin is a terminal -> help at once", helped and seconds < 1.5, detail)

    process = subprocess.Popen(
        [BASH, HOOK, *LAZY],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=changed,
        env=hook_env(changed),
        text=True,
    )
    time.sleep(1)
    output = process.communicate(claude(), timeout=60)
    check("input that arrives after 1s is still read", process.returncode == 2, output)
    run = Run(changed, claude(last_assistant_message="é日本 " * 150_000), *LAZY)
    check("a payload of over 2 MB is read whole", run.code == 2, run)
    run = Run(changed, "\n\n  " + claude(), *LAZY)
    check("newlines and spaces before the payload are fine", run.code == 2, run)


# --- Cursor: always exit 0, always JSON ------------------------------------------------------


def test_cursor(changed: Path, docs_only: Path) -> None:
    run = Run(changed, cursor(), *LAZY)
    check(
        "Cursor: N+1 -> exit 0 with a followup_message",
        run.code == 0 and list(run.reply) == ["followup_message"] and CHAIN in run.reply["followup_message"],
        run,
    )
    for count in (1, 4):
        run = Run(changed, cursor(count), *LAZY)
        check(f"Cursor: loop_count {count} still reports", run.code == 0 and "followup_message" in run.reply, run)
    for count in (5, 6, 99):
        run = Run(changed, cursor(count), *SPY_LAZY)
        check(
            f"Cursor: loop_count {count} -> {{}}, tests not run, so no endless loop",
            run.code == 0 and run.reply == {} and not tests_ran(),
            run,
        )
    run = Run(changed, cursor(5), *LAZY)
    check("Cursor: reaching the cap is stated on stderr", "5 follow-ups already sent" in run.err, run)
    for status in ("aborted", "error"):
        run = Run(changed, cursor(0, status), *SPY_LAZY)
        check(f"Cursor: status {status} -> {{}}, tests not run", run.reply == {} and not tests_ran(), run)
    run = Run(changed, cursor(), *EAGER)
    check("Cursor: clean tests -> {}, never empty output", run.code == 0 and run.reply == {}, run)
    run = Run(docs_only, cursor(), *EAGER)
    check("Cursor: only README.md changed -> {}", run.code == 0 and run.reply == {}, run)
    for tool in ("stride", "jq"):
        path = path_without(tool)
        run = Run(changed, cursor(), *LAZY, PATH=path)
        check(
            f"Cursor: {tool} missing -> says so, in valid JSON",
            run.code == 0 and "do not claim" in run.reply["followup_message"],
            run,
        )
        run = Run(changed, cursor(1), *LAZY, PATH=path)
        check(f"Cursor: {tool} missing, second time -> {{}}", run.code == 0 and run.reply == {}, run)
        run = Run(changed, cursor(7), *LAZY, PATH=path)
        check(f"Cursor: {tool} missing, the loop cap still holds", run.reply == {}, run)


# --- hostile names and text ------------------------------------------------------------------


def test_hostile_input(changed: Path) -> None:
    for name in (
        "a b/my models.py",
        "q'uote\"d models.py",
        "$(touch PWNED)models.py",
        "`touch PWNED`models.py",
        "; touch PWNED; models.py",
        "-rf models.py",
        "--output=PWNED models.py",
        "new\nline models.py",
        "*models.py",
        "\\models.py",
        "größe 日本 models.py",
        "&& touch PWNED # models.py",
        "%s%n models.py",
    ):
        folder = project({name: "x=1\n"})
        before = sorted(os.listdir(folder))
        run = Run(folder, claude(), *LAZY)
        check(
            f"file name {name!r} is seen, not executed",
            run.code == 2 and "PWNED" not in run.all and sorted(os.listdir(folder)) == before,
            (run, os.listdir(folder)),
        )
    folder = project({"$(touch PWNED).txt": "select a from b"})
    run = Run(folder, claude(), *SPY_LAZY)
    check(
        "hostile name of a file that is not code -> silent pass",
        run.silent_pass and not tests_ran() and not (folder / "PWNED").exists(),
        run,
    )
    run = Run(changed, claude(), *LAZY, "$(touch PWNED)", "; touch PWNED")
    check("hostile test arguments are passed on as text", run.code == 2 and not (changed / "PWNED").exists(), run)
    run = Run(changed, claude(cwd="$(touch PWNED)", last_assistant_message="'; touch PWNED; '"), *EAGER)
    check("hostile payload text is ignored", run.code == 0 and not (changed / "PWNED").exists(), run)
    folder = project({})
    os.mkfifo(folder / "pipe.py")
    (folder / "zero.py").symlink_to("/dev/zero")
    run = Run(folder, claude(), *LAZY)
    check("a FIFO and a link to /dev/zero do not hang it", run.seconds < 5, run)


# --- which changes start the tests -----------------------------------------------------------


def test_change_detection() -> None:
    for name, text, runs in (
        ("db/x.sql", "", True),
        ("a/schema.prisma", "", True),
        ("db/migrate/20260101_add.rb", "", True),
        ("app/api/routes/items.py", "", True),
        ("src/resolvers/user.ts", "", True),
        ("src/util.py", "rows = session.execute(q)", True),
        ("src/util.go", 'db.Query("SELECT id FROM t")', True),
        ("src/math.py", "def add(a,b): return a+b", False),
        ("docs/models.md", "select a from b", False),
        ("package.json", "{}", False),
        ("style.css", "", False),
    ):
        run = Run(project({name: text}), claude(), *SPY_EAGER)
        check(f"changed {name} -> {'tests run' if runs else 'skipped'}", tests_ran() == runs, run)

    folder = project({})
    origin = Path(tempfile.mkdtemp(dir=WORK))
    git(origin, "init", "-q", "--bare")
    git(folder, "remote", "add", "origin", str(origin))
    git(folder, "push", "-qu", "origin", "HEAD")
    write(folder, {"app/models.py": "class A: pass\n"})
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "agent")
    run = Run(folder, claude(), *SPY_EAGER)
    check("the agent committed but did not push -> tests run", tests_ran(), run)

    folder = project({"app/models.py": "class A: pass\n"})
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "models")
    (folder / "app/models.py").unlink()
    run = Run(folder, claude(), *SPY_EAGER)
    check("a deleted model file -> tests run", tests_ran(), run)

    folder = project({})
    worktree = folder.with_name(folder.name + " worktree")
    git(folder, "worktree", "add", "-q", "-b", "side", str(worktree))
    write(worktree, {"models.py": "x"})
    run = Run(worktree, claude(cwd=str(worktree)), *LAZY, CLAUDE_PROJECT_DIR=str(folder))
    check("Claude Code moved to a worktree -> the worktree is checked", run.code == 2, run)

    folder = project({"service/models.py": "x"})
    script = f"[ -f service/models.py ] && exec {shlex.join(LAZY)}"
    run = Run(folder / "service", claude(), "sh", "-c", script)
    check("started in a subfolder -> tests run from the repository root", run.code == 2, run)

    folder = Path(tempfile.mkdtemp(prefix="no git ", dir=WORK))
    run = Run(folder, claude(), *LAZY)
    check("no git repository -> checked every time", run.code == 2, run)

    folder = Path(tempfile.mkdtemp(prefix="no commits ", dir=WORK))
    git(folder, "init", "-q")
    write(folder, {"models.py": "x"})
    run = Run(folder, claude(), *LAZY)
    check("a repository without commits works", run.code == 2, run)


# --- secrets and clean-up --------------------------------------------------------------------


def test_secrets_and_cleanup(changed: Path) -> None:
    planted = ("PLANTED", "alice.private", "4111222233334444", "Müller", "日本", "LICKEY-SECRET", "dbpass")
    fixture = shlex.join((PYTHON, str(FIXTURES / "secrets_in_sql_test.py")))
    script = f"echo dbpass LICKEY-SECRET; echo dbpass >&2; exec {fixture}"
    run = Run(changed, claude(), "sh", "-c", script, STRIDE_BLOCK_UNSAFE_DDL="1")
    check(
        "planted secrets: the finding is shown, none of them leak",
        run.code == 2 and not any(value in run.all for value in planted) and no_temp_files(),
        run,
    )
    run = Run(changed, claude(), *LAZY, STRIDE_LICENSE_KEY="LICKEY-SECRET")
    check(
        "a bad licence key is explained, never printed",
        run.code == 1 and "unset STRIDE_LICENSE_KEY" in run.err and "LICKEY" not in run.all and no_temp_files(),
        run,
    )

    process = subprocess.Popen(
        [BASH, HOOK, "sleep", "30"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=changed,
        env=hook_env(changed),
        text=True,
        start_new_session=True,
    )
    process.stdin.write(claude())
    process.stdin.close()
    time.sleep(1.5)
    had_temp_files = not no_temp_files()
    os.killpg(process.pid, signal.SIGTERM)
    process.wait(10)
    check("killed by a timeout -> the temporary report is removed", had_temp_files and no_temp_files())


def main() -> int:
    with psycopg.connect(DATABASE_URL) as conn:
        if conn.execute("SELECT to_regclass('order_items')").fetchone() == (None,):
            print("The test database is empty. Run ./scripts/setup_pg.sh first.", file=sys.stderr)
            return 1
    BIN.mkdir()
    TMP.mkdir()
    (BIN / "stride").symlink_to(Path(STRIDE).resolve())
    # A script, not a link: a linked Python does not find its virtual environment.
    (BIN / "python").write_text(f'#!/bin/sh\nexec {shlex.quote(PYTHON)} "$@"\n')
    (BIN / "python").chmod(0o755)

    changed = project({"app/models.py": "class A: pass\n"})
    docs_only = project({"README.md": "select * from users\n"})
    test_skill()
    test_claude(changed, docs_only)
    test_no_input(changed)
    test_cursor(changed, docs_only)
    test_hostile_input(changed)
    test_change_detection()
    test_secrets_and_cleanup(changed)

    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
