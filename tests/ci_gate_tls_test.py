"""ci-gate for tests that connect with TLS, to PostgreSQL servers with and without it.

    python tests/ci_gate_tls_test.py [--all-drivers]

Every driver runs the same N+1 and the same dangerous migration over each combination of encrypted and
plain connections. What Rowtrap reports has to be the same each time.

Starts two throwaway servers, so it needs initdb, pg_ctl, psql and openssl on the PATH, and no database.
Runs the drivers that are installed: psycopg, psycopg2, asyncpg, node-postgres (npm install in
tests/drivers/node), pgx and lib/pq (Go). With --all-drivers a missing one is a failure.
Set ROWTRAP_BIN to test another binary than target/release/rowtrap.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROWTRAP = str(Path(os.environ.get("ROWTRAP_BIN", ROOT / "target/release/rowtrap")).resolve())
DRIVERS = ROOT / "tests/drivers"
# Nothing of the caller's own settings may decide how a case connects.
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "ROWTRAP", "STRIDE", "SSL", "NODE_")) and k != "DATABASE_URL"}
PASSWORD = "throwaway-test"
HOST = "db.example.test"
SEED = f"""
CREATE ROLE team;
CREATE ROLE app LOGIN PASSWORD '{PASSWORD}' IN ROLE team;
CREATE ROLE strict LOGIN PASSWORD '{PASSWORD}' IN ROLE team;
CREATE ROLE easy LOGIN IN ROLE team;
GRANT CREATE ON SCHEMA public TO team;
CREATE TABLE parents (id int PRIMARY KEY);
CREATE TABLE children (id int PRIMARY KEY, parent_id int, note text);
INSERT INTO parents SELECT generate_series(1, 20);
INSERT INTO children SELECT i, 1 + i % 20, 'note ' || i FROM generate_series(0, 39) i;
ALTER TABLE parents OWNER TO team;
ALTER TABLE children OWNER TO team;
"""
# `easy` needs no password. `app` and `strict` log in with SCRAM, `strict` only over TLS, as on RDS.
HBA = """hostnossl all strict all reject
host all postgres,easy all trust
host all app,strict all scram-sha-256
"""
results: list[bool] = []


def check(name: str, ok: object, shown: object = "") -> None:
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"\n      {str(shown)[-2500:]}"), flush=True)


def run(*args: object, **kwargs) -> str:
    return subprocess.run([str(a) for a in args], check=True, env=ENV | {"LC_ALL": "C"}, capture_output=True, text=True, **kwargs).stdout


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def certificate(folder: Path, name: str, san: str) -> None:
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=folder)
    (folder / f"{name}.cnf").write_text(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n")
    run("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", f"{name}.cnf", "-out", f"{name}.crt", cwd=folder)
    (folder / f"{name}.key").chmod(0o600)


class Server:
    def __init__(self, folder: Path, tls: bool) -> None:
        self.data, self.port = folder / ("tls" if tls else "plain"), free_port()
        run("initdb", "-D", self.data, "-U", "postgres", "--auth=trust", "--locale=C", "-E", "UTF8")
        with (self.data / "postgresql.conf").open("a") as conf:
            conf.write(f"port={self.port}\nlisten_addresses='127.0.0.1'\nunix_socket_directories=''\nfsync=off\npassword_encryption='scram-sha-256'\n")
            if tls:
                conf.write(f"ssl=on\nssl_cert_file='{folder}/server.crt'\nssl_key_file='{folder}/server.key'\n")
        (self.data / "pg_hba.conf").write_text(HBA)
        subprocess.run(["pg_ctl", "-D", self.data, "-l", folder / f"{self.data.name}.log", "-w", "start"], check=True, env=ENV | {"LC_ALL": "C"}, stdout=subprocess.DEVNULL)
        self.sql(SEED)

    def sql(self, text: str) -> None:
        run("psql", f"postgresql://postgres@127.0.0.1:{self.port}/postgres", "-qXv", "ON_ERROR_STOP=1", "-c", text)

    def stop(self) -> None:
        if (self.data / "postmaster.pid").exists():
            subprocess.run(["pg_ctl", "-D", self.data, "-m", "immediate", "stop"], env=ENV, stdout=subprocess.DEVNULL)


class Gate:
    """One ci-gate run of the workload, or of another command."""

    def __init__(self, folder: Path, server: Server, command: list[str], user: str = "easy", query: str = "", flags: tuple[object, ...] = (), **env: str) -> None:
        server.sql("DROP INDEX IF EXISTS children_note; ALTER TABLE children ALTER COLUMN note DROP NOT NULL")
        work = folder / "work"
        shutil.rmtree(work, ignore_errors=True)
        (work / "tmp").mkdir(parents=True)
        url = f"postgresql://{user}:{PASSWORD}@127.0.0.1:{server.port}/postgres{'?' if query else ''}{query}"
        # HOME: a root certificate of the caller changes what libpq accepts.
        settings = {"HOME": str(work), "DATABASE_URL": url, "TMPDIR": str(work / "tmp"), "PGCONNECT_TIMEOUT": "10", **env}
        if command[0] == "go" or "GOCACHE" in ENV:
            settings["HOME"] = ENV["HOME"]
        report = folder / "report.json"
        report.unlink(missing_ok=True)
        done = subprocess.run(
            [ROWTRAP, "ci-gate", "--block-unsafe-ddl", *map(str, flags), "--json-out", str(report), "--", *command],
            env=ENV | settings, cwd=work, capture_output=True, text=True, timeout=90,
        )
        self.code, self.out, self.err = done.returncode, done.stdout, done.stderr
        self.written = sorted(str(p.relative_to(work)) for p in work.rglob("*") if p.is_file())
        result = re.search(r"^RESULT (.*)$", self.out, re.M)
        tls = json.loads(result[1]) if result else {}
        self.client_tls, self.server_tls = tls.get("client_tls"), tls.get("server_tls")
        self.found, self.test_exit_code = None, None
        if report.exists():
            r = json.loads(report.read_text())
            chains = [(c["join_key"], c["observed_child_queries"], c["queries_eliminated"]) for c in r["audit"]["chains"]]
            locks = [(d["rule"], d["sql"], d["lock_risk"]) for d in r["safety"]["unsafe_ddl"]]
            self.test_exit_code = r["test_exit_code"]
            self.found = (r["verdict"], r["audit"]["intercepted_queries"], chains, locks)

    def __str__(self) -> str:
        return f"exit {self.code}, client TLS {self.client_tls}, server TLS {self.server_tls}, {self.found}\n      " + (self.out + self.err).strip().replace("\n", "\n      ")


def drivers(folder: Path, everything: bool) -> dict[str, list[str]]:
    found: dict[str, list[str] | None] = {}
    for name in ("psycopg", "psycopg2", "asyncpg"):
        found[name] = [sys.executable, str(DRIVERS / "tls_app.py"), name] if importlib.util.find_spec(name) else None
    node = shutil.which("node")
    found["node-postgres"] = [node, str(DRIVERS / "node/tls_app.mjs")] if node and (DRIVERS / "node/node_modules/pg").exists() else None
    app = folder / "go-app"
    built = shutil.which("go") and subprocess.run(["go", "build", "-o", app, "./tls"], cwd=DRIVERS / "go", env=ENV).returncode == 0
    found["pgx"], found["lib/pq"] = ([str(app), "pgx"], [str(app), "pq"]) if built else (None, None)
    for name, command in found.items():
        if command is None:
            check(f"{name} is installed", False) if everything else print(f"SKIP  {name}: not installed")
    return {name: command for name, command in found.items() if command}


def raw_certificate(port: int) -> tuple[bytes, str]:
    """What a client sees: the certificate and the TLS version."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), 10) as raw:
        raw.sendall(struct.pack("!ii", 8, 80877103))
        assert raw.recv(1) == b"S"
        with context.wrap_socket(raw, server_hostname="localhost") as tls:
            return tls.getpeercert(True) or b"", tls.version() or ""


def every_driver(folder: Path, plain: Server, tls: Server, installed: dict[str, list[str]]) -> None:
    for name, command in installed.items():
        # node-postgres checks the certificate with sslmode=require, unlike all others, and has its own word
        # for what they do. Without a word about TLS it uses none.
        require = "sslmode=no-verify" if name == "node-postgres" else "sslmode=require"
        baseline = Gate(folder, plain, command, query="sslmode=disable")
        n1 = baseline.found and baseline.found[2] == [("parents.id -> children.parent_id", 8, 6)]
        locks = baseline.found and [rule for rule, _, _ in baseline.found[3]] == ["create-index-without-concurrently", "set-not-null"]
        check(f"{name}: plain connections: the N+1 and both locks are found", baseline.code == 2 and n1 and locks and not baseline.server_tls and not baseline.client_tls, baseline)
        if name == "node-postgres":
            gate = Gate(folder, tls, command, query="sslmode=require")
            check(f"{name}: sslmode=require fails, because it checks the certificate, and Rowtrap says so", gate.test_exit_code == 1 and "hung up when they saw the certificate" in gate.err and "node-postgres" in gate.err, gate)
        prefers = name in ("psycopg", "psycopg2", "asyncpg", "pgx")
        for what, server, user, query, client_tls, server_tls in (
            ("no sslmode, server without TLS", plain, "easy", "sslmode=disable" if name == "lib/pq" else "", prefers, False),
            ("sslmode=require, server without TLS", plain, "easy", require, True, False),
            ("sslmode=require, server with TLS", tls, "easy", require, True, True),
            ("sslmode=require, server with TLS and SCRAM", tls, "app", require, True, None),
            ("sslmode=disable, server with TLS and SCRAM", tls, "app", "sslmode=disable", False, False),
        ):
            gate = Gate(folder, server, command, user, query)
            same = gate.code == 2 and gate.found == baseline.found
            encrypted = gate.client_tls in (client_tls, None) and (server_tls is None or gate.server_tls == server_tls)
            check(f"{name}: {what}: the same report", same and encrypted, f"{gate}\n      baseline: {baseline.found}")


def the_two_connections(folder: Path, plain: Server, tls: Server, app: list[str]) -> None:
    """Which are encrypted, with libpq."""
    strict, cert = ("--upstream-tls", "require"), ("--tls-cert", folder / "rowtrap.crt", "--tls-key", folder / "rowtrap.key")
    verify = f"sslmode=verify-full&sslrootcert={folder}/ca.crt"
    server = ("--upstream-ca", folder / "ca.crt", "--upstream-sni", HOST)
    off = "channel_binding=disable"
    for name, target, user, query, flags, expected, said in (
        ("sslmode=prefer", plain, "easy", "sslmode=prefer", (), (True, False), ""),
        ("sslmode=allow", plain, "easy", "sslmode=allow", (), (False, False), ""),
        ("sslmode=require, but the server has no TLS: works, and says so", plain, "easy", "sslmode=require", (), (True, False), "DATABASE_URL asks for TLS, but 127.0.0.1"),
        ("no sslmode, and the server has no TLS: nothing to say", plain, "easy", "", (), (True, False), None),
        ("SCRAM over TLS: the server's side goes without, and it says so", tls, "app", "sslmode=require", (), (True, False), "went without TLS"),
        ("SCRAM over TLS without channel binding: both", tls, "app", f"sslmode=require&{off}", (), (True, True), None),
        ("a server that insists on TLS, without channel binding", tls, "strict", f"sslmode=require&{off}", (), (True, True), None),
        ("--upstream-tls=auto is the default", tls, "easy", "sslmode=require", ("--upstream-tls", "auto"), (True, True), None),
        ("--upstream-tls=disable", tls, "easy", "sslmode=require", ("--upstream-tls", "disable"), (True, False), None),
        ("--upstream-tls=require, plain tests", tls, "strict", "sslmode=disable", strict, (False, True), None),
        ("--upstream-tls=require, libpq's default", tls, "strict", "", strict, (False, True), None),
        ("--upstream-tls=require, sslmode=require", tls, "strict", f"sslmode=require&{off}", strict, (True, True), None),
        ("sslmode=verify-full with a certificate for Rowtrap", tls, "strict", f"{verify}&{off}", (*cert, *server), (True, True), None),
        ("sslmode=verify-ca with a certificate for Rowtrap", tls, "easy", verify.replace("full", "ca"), (*cert, *server), (True, True), None),
    ):
        gate = Gate(folder, target, app, user, query, flags)
        quiet = said is None and not re.search(r"hint:|note:", gate.err)
        check(name, gate.code == 2 and (gate.client_tls, gate.server_tls) == expected and (quiet or (said is not None and said in gate.err)), gate)
        check("  no file is written", gate.written == [], gate.written)

    # What can't work says why, and what does.
    root = folder / "home/.postgresql"
    root.mkdir(parents=True)
    shutil.copy(folder / "ca.crt", root / "root.crt")
    for name, target, user, query, flags, env, said in (
        ("sslmode=verify-full", tls, "easy", verify, (), {}, ["DATABASE_URL makes your tests check the server's certificate", "--tls-cert and --tls-key", "sslmode=disable"]),
        ("PGSSLMODE=verify-ca", tls, "easy", "", (), {"PGSSLMODE": "verify-ca", "PGSSLROOTCERT": str(folder / "ca.crt")}, ["PGSSLMODE makes your tests check", "--tls-cert and --tls-key"]),
        ("sslmode=require with a root.crt in the home folder", tls, "easy", "sslmode=require", (), {"HOME": str(folder / "home")}, ["1 connection(s) asked for TLS and hung up", "root.crt"]),
        ("SCRAM on a server that insists on TLS", tls, "strict", "sslmode=require", (), {}, ["channel_binding=disable", "PGCHANNELBINDING=disable", "--upstream-tls=require"]),
        ("--upstream-tls=require for a server without TLS", plain, "easy", "sslmode=require", strict, {}, ["refused SSLRequest"]),
        ("tests that insist, while --upstream-tls=require decides", tls, "easy", "", strict, {"INSIST": "1"}, ["1 connection(s) insisted on TLS", "leave --upstream-tls out"]),
        ("a wrong password over TLS", tls, "app", "sslmode=require&password=wrong", (), {}, ["password authentication failed"]),
    ):
        command = app
        if "INSIST" in env:
            command = ["sh", "-c", 'psql "$DATABASE_URL?sslmode=require" -Xc "SELECT 1"']
        gate = Gate(folder, target, command, user, query, flags, **env)
        text = gate.out + gate.err
        check(f"{name}: fails, and says what to do", gate.test_exit_code not in (0, None) and all(s in text for s in said) and PASSWORD not in gate.err, gate)
    gate = Gate(folder, tls, app, "strict", "sslmode=require", PGCHANNELBINDING="disable")
    check("  and that works: PGCHANNELBINDING=disable", (gate.client_tls, gate.server_tls, gate.code) == (True, True, 2), gate)
    gate = Gate(folder, tls, app, "strict", "sslmode=disable", strict)
    check("  and so does sslmode=disable with --upstream-tls=require", (gate.client_tls, gate.server_tls, gate.code) == (False, True, 2), gate)


def the_wire(folder: Path, plain: Server, tls: Server) -> None:
    """Big answers, COPY, cancellation and many logins over TLS, and the certificate."""
    script = folder / "wire.py"
    script.write_text(
        "import os, threading, time, psycopg\n"
        "url = os.environ['DATABASE_URL']\n"
        "with psycopg.connect(url, autocommit=True) as c:\n"
        "    big = c.execute(\"SELECT string_agg(md5(i::text), '') FROM generate_series(1, 200000) i\").fetchone()[0]\n"
        "    assert len(big) == 6400000 and c.execute('SELECT md5(%s)', (big,)).fetchone()[0] == c.execute('SELECT md5(%b)', (big,)).fetchone()[0]\n"
        "    c.execute('CREATE TEMP TABLE t (id int, body text)')\n"
        "    with c.cursor().copy('COPY t FROM STDIN') as copy:\n"
        "        for i in range(100000): copy.write_row((i, 'x' * 50))\n"
        "    with c.cursor().copy('COPY t TO STDOUT') as copy:\n"
        "        assert sum(1 for _ in copy.rows()) == 100000\n"
        "    threading.Timer(0.5, c.cancel).start()\n"
        "    started = time.monotonic()\n"
        "    try: c.execute('SELECT pg_sleep(30)'); raise SystemExit('not cancelled')\n"
        "    except psycopg.errors.QueryCanceled: assert time.monotonic() - started < 5\n"
        "    assert c.execute('SELECT 1').fetchone() == (1,)\n"
        "for _ in range(50):\n"
        "    with psycopg.connect(url) as c: assert c.execute('SELECT 1').fetchone() and c.pgconn.ssl_in_use\n"
        "print('ALL GOOD')\n"
    )
    for name, server in (("server without TLS", plain), ("server with TLS", tls)):
        gate = Gate(folder, server, [sys.executable, str(script)], query="sslmode=require")
        check(f"sslmode=require, {name}: big answers, COPY both ways, cancel and 50 logins", gate.code == 0 and "ALL GOOD" in gate.out, gate)

    # An app that is killed says no goodbye. Between two messages, that is an ordinary end, with or without TLS.
    leave = folder / "leave.py"
    leave.write_text(
        "import os, socket, ssl, struct, sys, psycopg\n"
        "if sys.argv[1] == 'between':\n"
        "    c = psycopg.connect(os.environ['DATABASE_URL'], autocommit=True)\n"
        "    for i in c.execute('SELECT id FROM parents ORDER BY id').fetchall():\n"
        "        c.execute('SELECT * FROM children WHERE parent_id = %s', i).fetchall()\n"
        "    os._exit(0)\n"
        "s = socket.create_connection(('127.0.0.1', int(os.environ['ROWTRAP_PORT'])))\n"
        "s.sendall(struct.pack('!ii', 8, 80877103)); assert s.recv(1) == b'S'\n"
        "s = ssl._create_unverified_context().wrap_socket(s, suppress_ragged_eofs=False)\n"
        "start = struct.pack('!i', 196608) + b'user\\0easy\\0database\\0postgres\\0\\0'\n"
        "s.sendall(struct.pack('!i', len(start) + 4) + start)\n"
        "got = b''\n"
        "while not got.endswith(b'Z\\0\\0\\0\\5I'): got += s.recv(4096)\n"
        "s.sendall(b'Q\\0\\0\\0\\x40SELECT')\n"
        "os._exit(0)\n"
    )
    ends = {}
    for name, query, how in (("plain", "sslmode=disable", "between"), ("TLS", "sslmode=require", "between"), ("cut", "sslmode=require", "within")):
        gate = Gate(folder, plain, [sys.executable, str(leave), how], query=query, flags=("--allow-zero-queries",), RUST_LOG="debug")
        ends[name] = (gate.found and gate.found[:3], len(re.findall(r"session \S+ ended: ", gate.err + gate.out)))
    check("an app that exits without a goodbye: the same result with and without TLS", ends["plain"] == ends["TLS"] and len(ends["TLS"][0][2]) == 1 and ends["TLS"][1] == 0, ends)
    check("  but a message that was cut off is still an error", ends["cut"][1] == 1, ends)

    seen = []
    for _ in range(2):
        code = f"import sys; sys.path.insert(0, {str(ROOT / 'tests')!r}); import os, hashlib, ci_gate_tls_test as t\nfor _ in range(2):\n    der, version = t.raw_certificate(int(os.environ['ROWTRAP_PORT'])); print('CERT', hashlib.sha256(der).hexdigest(), version)"
        gate = Gate(folder, plain, [sys.executable, "-B", "-c", code], flags=("--allow-zero-queries",))
        seen.append(re.findall(r"^CERT (\S+) (\S+)$", gate.out, re.M))
    check("the certificate is made for each run, and stays the same during it", len(seen[0]) == len(seen[1]) == 2 and seen[0][0] == seen[0][1] != seen[1][0], seen)
    check("TLS 1.3", all(version == "TLSv1.3" for pair in seen for _, version in pair), seen)

    # PostgreSQL 17 clients can start TLS without asking first. Rowtrap can't, and must not leave them hanging.
    if "sslnegotiation" in run("psql", "--help=variables") or int(re.search(r"\d+", run("psql", "--version"))[0]) >= 17:
        started = time.monotonic()
        gate = Gate(folder, tls, ["sh", "-c", 'psql "$DATABASE_URL" -Xc "SELECT 1"'], query="sslmode=require&sslnegotiation=direct")
        check("sslnegotiation=direct fails at once", gate.test_exit_code not in (0, None) and time.monotonic() - started < 8, gate)


def main() -> int:
    folder = Path(tempfile.mkdtemp(prefix="rowtrap-tls-"))
    servers: list[Server] = []
    try:
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test CA", "-keyout", "ca.key", "-out", "ca.crt", cwd=folder)
        certificate(folder, "server", f"DNS:{HOST}")
        certificate(folder, "rowtrap", "DNS:localhost,IP:127.0.0.1")
        for tls in (False, True):
            servers.append(Server(folder, tls))
        plain, tls_server = servers
        installed = drivers(folder, "--all-drivers" in sys.argv)
        every_driver(folder, plain, tls_server, installed)
        the_two_connections(folder, plain, tls_server, installed["psycopg"])
        the_wire(folder, plain, tls_server)
    finally:
        for server in servers:
            server.stop()
        shutil.rmtree(folder, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
