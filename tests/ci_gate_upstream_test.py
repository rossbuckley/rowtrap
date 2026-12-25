"""Which PostgreSQL server ci-gate sends the tests to when --upstream is not given.

A wrong server can still pass every check, so each case asks the server that answered for its name.
Starts two throwaway servers, so it needs initdb, pg_ctl, psql and jq on the PATH, and no database.
Set ROWTRAP_BIN to test another binary than target/release/rowtrap.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROWTRAP = str(Path(os.environ.get("ROWTRAP_BIN", ROOT / "target/release/rowtrap")).resolve())
# Nothing of the caller's own settings may decide where a case goes.
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "ROWTRAP", "STRIDE")) and k != "DATABASE_URL"}
ENV |= {"LC_ALL": "C", "PGCONNECT_TIMEOUT": "5"}
SECRETS = ("alice", "hunter2", "s3cret-param")
ASK = "Pass --upstream host:port with the server your tests should use."
results: list[bool] = []


def check(name: str, ok: bool, shown: object = "") -> None:
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"\n      {shown}"))


def free_ports() -> list[int]:
    """Two of them, never 5432."""
    with socket.socket() as a, socket.socket() as b:
        ports = []
        for s in (a, b):
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
        return ports


class Gate:
    """One ci-gate run. The test command writes the name of the server that answered to a file."""

    def __init__(self, folder: Path, env: dict[str, str], *flags: str, command: str = 'psql "$DATABASE_URL"') -> None:
        answer = folder / "answer"
        answer.unlink(missing_ok=True)
        self.files = [folder / f"report.{kind}" for kind in ("json", "md", "xml", "html")]
        for file in self.files:
            file.unlink(missing_ok=True)
        outputs = [x for flag, file in zip(("--json-out", "--markdown-out", "--junit-out", "--html-out"), self.files) for x in (flag, str(file))]
        script = f"echo none > '{answer}'; {command} -XAtc 'SHOW cluster_name' > '{answer}'"
        done = subprocess.run([ROWTRAP, "ci-gate", *flags, *outputs, "--", "sh", "-c", script], env=ENV | env, capture_output=True, text=True, timeout=60)
        self.code, self.out, self.err = done.returncode, done.stdout, done.stderr
        self.server = answer.read_text().strip() if answer.exists() else "the tests did not run"
        self.report = json.loads(self.files[0].read_text()) if self.files[0].exists() else None

    def __str__(self) -> str:
        return f"exit {self.code}, answered by: {self.server}\n      " + self.err.strip().replace("\n", "\n      ")


def main() -> int:
    folder = Path(tempfile.mkdtemp(prefix="rowtrap-upstream-"))
    ports = dict(zip("AB", free_ports()))
    try:
        for name, port in ports.items():
            data = folder / name
            subprocess.run(["initdb", "-D", data, "-U", "postgres", "--auth=trust", "--locale=C", "-E", "UTF8"], env=ENV, check=True, capture_output=True)
            with (data / "postgresql.conf").open("a") as conf:
                conf.write(f"port={port}\nlisten_addresses='127.0.0.1'\nunix_socket_directories=''\ncluster_name='server {name}'\nlog_connections=on\nfsync=off\n")
            subprocess.run(["pg_ctl", "-D", data, "-l", folder / f"{name}.log", "-w", "start"], env=ENV, check=True, stdout=subprocess.DEVNULL)
        a, b = ports["A"], ports["B"]
        for port in (a, b):
            subprocess.run(["psql", f"postgresql://postgres@127.0.0.1:{port}/postgres", "-qc", "CREATE ROLE alice LOGIN"], env=ENV, check=True)
        login = "alice:hunter2"
        url = f"postgresql://{login}@127.0.0.1:{b}/postgres?application_name=s3cret-param"
        visits_to_a = lambda: (folder / "A.log").read_text().count("connection received")
        before = visits_to_a()

        # The report from the field: DATABASE_URL on another port, no --upstream.
        run = Gate(folder, {"DATABASE_URL": url})
        check("DATABASE_URL points to B: the tests reach B", run.code == 0 and run.server == "server B", run)
        check("  and the start says so", f"upstream 127.0.0.1:{b} (from DATABASE_URL)" in run.err, run)
        check("  and so does the report", run.report is not None and run.report["audit"]["upstream"] == f"127.0.0.1:{b}", run)

        for name, env, flags, command, source in [
            ("postgres:// and localhost", {"DATABASE_URL": f"postgres://{login}@localhost:{b}/postgres"}, [], None, "from DATABASE_URL"),
            ("a driver in the scheme", {"DATABASE_URL": f"postgresql+psycopg://{login}@127.0.0.1:{b}/postgres"}, [], 'psql "postgresql${DATABASE_URL#postgresql+psycopg}"', "from DATABASE_URL"),
            ("the server in the parameters", {"DATABASE_URL": f"postgresql://{login}@/postgres?host=127.0.0.1&port={b}"}, [], None, "from DATABASE_URL"),
            ("the key=value form", {"DATABASE_URL": f"host=127.0.0.1 port={b} user=alice password=hunter2 dbname=postgres"}, [], None, "from DATABASE_URL"),
            ("a password with special characters", {"DATABASE_URL": f"postgresql://alice:h%40%3A%2F%3F%23@127.0.0.1:{b}/postgres"}, [], None, "from DATABASE_URL"),
            ("DATABASE_URL and equal PGHOST and PGPORT", {"DATABASE_URL": url, "PGHOST": "127.0.0.1", "PGPORT": str(b)}, [], None, "from DATABASE_URL"),
            ("PGHOST and PGPORT", {"PGHOST": "127.0.0.1", "PGPORT": str(b)}, [], 'PGPORT=$ROWTRAP_PORT psql -U alice -d postgres', "from PGHOST and PGPORT"),
            ("PGPORT alone", {"PGPORT": str(b)}, [], 'PGPORT=$ROWTRAP_PORT psql -h 127.0.0.1 -U alice -d postgres', "from PGPORT"),
            ("a URL without a host, and PGHOST", {"DATABASE_URL": f"postgresql://{login}@:{b}/postgres", "PGHOST": "127.0.0.1"}, [], None, "from PGHOST"),
            ("--upstream B wins over DATABASE_URL A", {"DATABASE_URL": f"postgresql://{login}@127.0.0.1:{a}/postgres"}, ["--upstream", f"127.0.0.1:{b}"], None, "--upstream"),
        ]:
            run = Gate(folder, env, *flags, **({"command": command} if command else {}))
            check(f"{name}: B", run.code == 0 and run.server == "server B" and f"upstream 127.0.0.1:{b} ({source}" in run.err.replace("localhost", "127.0.0.1"), run)
        check("  and says that it does", f"note: --upstream 127.0.0.1:{b} overrides DATABASE_URL, which points to 127.0.0.1:{a}\n" in run.err, run)
        check("server A never saw a connection", visits_to_a() == before, (folder / "A.log").read_text()[-800:])

        # No single server: stop before the tests start, and never fall back to 5432.
        for name, env in [
            ("a socket in the parameters", {"DATABASE_URL": f"postgresql://{login}@/postgres?host=/var/run/postgresql"}),
            ("a socket as the host", {"DATABASE_URL": f"postgresql://{login}@%2Fvar%2Frun%2Fpostgresql/postgres"}),
            ("a socket in the key=value form", {"DATABASE_URL": "host=/var/run/postgresql user=alice password=hunter2"}),
            ("two servers", {"DATABASE_URL": f"postgresql://{login}@127.0.0.1:{a},127.0.0.1:{b}/postgres"}),
            ("no host", {"DATABASE_URL": f"postgresql://{login}@/postgres"}),
            ("a port that is not a number", {"DATABASE_URL": f"postgresql://{login}@127.0.0.1:hunter2/postgres"}),
            ("a password that is not encoded", {"DATABASE_URL": f"postgresql://alice:hun/ter2@127.0.0.1:{b}/postgres"}),
            ("another database", {"DATABASE_URL": f"mysql://{login}@127.0.0.1:{b}/app"}),
            ("not a URL", {"DATABASE_URL": "hunter2"}),
            ("PGPORT disagrees", {"DATABASE_URL": url, "PGPORT": str(a)}),
            ("PGHOST disagrees", {"DATABASE_URL": url, "PGHOST": "db.example.test"}),
            ("PGHOST is a socket", {"PGHOST": "/var/run/postgresql"}),
        ]:
            run = Gate(folder, env)
            refused = run.code == 4 and run.server == "the tests did not run" and run.report is None and ASK in run.err
            check(f"{name}: refused", refused and not any(s in run.err + run.out for s in (*SECRETS, "ter2")), run)

        # Even when the shell has already put the URL into the test command.
        run = Gate(folder, {"DATABASE_URL": url}, command=f'true "{url}"; psql "$DATABASE_URL"')
        written = "".join(file.read_text() for file in run.files if file.exists())
        check("no output or report shows credentials or parameters", run.server == "server B" and "$DATABASE_URL" in written and not any(s in run.out + run.err + written for s in SECRETS), run)
        run = Gate(folder, {"DATABASE_URL": f"{url}&sslmode=require"})
        check("  nor does the note about TLS", run.server == "server B" and "DATABASE_URL asks for TLS, but" in run.err and not any(s in run.err for s in SECRETS), run)

        # The agent hook passes --upstream only when ROWTRAP_UPSTREAM is set.
        tools, work = folder / "bin", folder / "work"
        tools.mkdir()
        work.mkdir()
        (tools / "rowtrap").symlink_to(ROWTRAP)
        for name, extra, expected in [
            ("DATABASE_URL", {"DATABASE_URL": url}, "server B"),
            ("ROWTRAP_UPSTREAM", {"DATABASE_URL": url.replace(str(b), str(a)), "ROWTRAP_UPSTREAM": f"127.0.0.1:{b}"}, "server B"),
        ]:
            answer = work / "answer"
            answer.unlink(missing_ok=True)
            hook = subprocess.run(
                [str(ROOT / "scripts/agent-hook.sh"), "sh", "-c", f"psql \"$DATABASE_URL\" -XAtc 'SHOW cluster_name' > '{answer}'"],
                input='{"hook_event_name":"Stop","stop_hook_active":false}', cwd=work, capture_output=True, text=True, timeout=60,
                env=ENV | extra | {"PATH": f"{tools}:{ENV['PATH']}"},
            )
            got = answer.read_text().strip() if answer.exists() else "nobody"
            check(f"the agent hook with {name}: B", hook.returncode == 0 and got == expected, (hook.returncode, got, hook.stderr))
        check("server A still never saw a connection", visits_to_a() == before, (folder / "A.log").read_text()[-800:])
    finally:
        for name in ports:
            if (folder / name / "postmaster.pid").exists():
                subprocess.run(["pg_ctl", "-D", folder / name, "-m", "immediate", "stop"], env=ENV, stdout=subprocess.DEVNULL)
        shutil.rmtree(folder, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
