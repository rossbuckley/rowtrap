"""Logins through Rowtrap to a PostgreSQL that forces TLS and SCRAM passwords, as RDS for PostgreSQL 15+ does.

Starts its own throwaway server, so it needs initdb, pg_ctl, psql and openssl on the PATH, and no database.
Set ROWTRAP_BIN to test another binary than target/release/rowtrap.
"""
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROWTRAP = os.environ.get("ROWTRAP_BIN", str(ROOT / "target/release/rowtrap"))
HOST = "db.example.test"
ENV = {**os.environ, "LC_ALL": "C", "PGPASSWORD": "throwaway-test"}
results: list[bool] = []


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(*args: str, **kwargs) -> str:
    return subprocess.run(args, check=True, env=ENV, capture_output=True, text=True, **kwargs).stdout


def certificate(folder: Path, name: str, san: str) -> None:
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=folder)
    (folder / f"{name}.cnf").write_text(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n")
    run("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", f"{name}.cnf", "-out", f"{name}.crt", cwd=folder)
    (folder / f"{name}.key").chmod(0o600)


def login(folder: Path, command: str, server: int, flags: list[str], conninfo: str) -> tuple[str, str]:
    """What psql says, and what Rowtrap logs."""
    port, metrics = free_port(), free_port()
    log = folder / "rowtrap.log"
    with log.open("w") as out:
        process = subprocess.Popen(
            [ROWTRAP, command, "--listen", f"127.0.0.1:{port}", "--metrics-listen", f"127.0.0.1:{metrics}", "--upstream", f"127.0.0.1:{server}", *flags],
            stdout=out, stderr=out, env=ENV,
        )
        try:
            for _ in range(100):
                with socket.socket() as s:
                    if s.connect_ex(("127.0.0.1", port)) == 0:
                        break
                time.sleep(0.05)
            done = subprocess.run(
                ["psql", f"host=127.0.0.1 port={port} user=app dbname=postgres connect_timeout=5 {conninfo}", "-XAtc", "SELECT 'CONNECTED'"],
                env=ENV, capture_output=True, text=True, timeout=20,
            )
        finally:
            process.send_signal(signal.SIGINT)
            process.wait(20)
    return done.stdout + done.stderr, log.read_text()


def main() -> int:
    folder = Path(tempfile.mkdtemp(prefix="rowtrap-tls-"))
    data, server = folder / "data", free_port()
    try:
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test CA", "-keyout", "ca.key", "-out", "ca.crt", cwd=folder)
        certificate(folder, "server", f"DNS:{HOST}")
        certificate(folder, "rowtrap", "DNS:localhost,IP:127.0.0.1")
        run("initdb", "-D", str(data), "-U", "postgres", "--auth=trust", "--locale=C", "-E", "UTF8")
        with (data / "postgresql.conf").open("a") as conf:
            conf.write(
                f"ssl=on\nssl_cert_file='{folder}/server.crt'\nssl_key_file='{folder}/server.key'\n"
                "password_encryption='scram-sha-256'\nlisten_addresses='127.0.0.1'\nunix_socket_directories=''\n"
            )
        (data / "pg_hba.conf").write_text("hostssl all postgres 127.0.0.1/32 trust\nhostssl all app 127.0.0.1/32 scram-sha-256\n")
        subprocess.run(["pg_ctl", "-D", str(data), "-o", f"-p {server}", "-l", str(folder / "pg.log"), "-w", "start"], check=True, env=ENV, stdout=subprocess.DEVNULL)
        run("psql", f"host=127.0.0.1 port={server} user=postgres dbname=postgres sslmode=require", "-qc", "CREATE ROLE app LOGIN PASSWORD 'throwaway-test'")

        ca, sni = ["--upstream-ca", str(folder / "ca.crt")], ["--upstream-sni", HOST]
        require, full = ["--upstream-tls", "require"], ["--upstream-tls", "verify-full"]
        front = ["--tls-cert", str(folder / "rowtrap.crt"), "--tls-key", str(folder / "rowtrap.key")]
        plain, tls, off = "sslmode=disable", "sslmode=require", "channel_binding=disable"
        verified = f"sslmode=verify-full sslrootcert={folder}/ca.crt {off}"
        for name, flags, conninfo, expected, logged in (
            ("plaintext app, TLS server", require, plain, "CONNECTED", ""),
            ("plaintext app, verified server", [*full, *sni, *ca], plain, "CONNECTED", ""),
            ("app with libpq's defaults", [*full, *sni, *ca], "", "CONNECTED", ""),
            ("wrong password still fails", require, f"{plain} password=wrong", "password authentication failed", ""),
            ("app that insists on channel binding still refuses", require, f"{plain} channel_binding=require", "channel binding", ""),
            ("TLS on both sides", [*full, *sni, *ca, *front], f"{tls} {off}", "CONNECTED", ""),
            ("TLS on both sides, verified", [*full, *sni, *ca, *front], verified, "CONNECTED", ""),
            ("TLS on both sides, channel binding: says what to change", [*full, *sni, *ca, *front], tls, "channel_binding=disable", "channel_binding=disable"),
            ("unknown CA: says what to pass", [*full, *sni], plain, "--upstream-ca", "--upstream-ca"),
            ("wrong host name: says what to pass", [*full, *ca], plain, "--upstream-sni", "--upstream-sni"),
            ("no TLS to a server that forces it", [], plain, "no encryption", ""),
        ):
            for command in ("proxy", "audit"):
                said, log = login(folder, command, server, flags, conninfo)
                good = expected in said and logged in log and ("CONNECTED" in said) == (expected == "CONNECTED")
                results.append(good)
                print(f"{'PASS' if good else 'FAIL'} {command}: {name}" + ("" if good else f"   <<< {said!r} {log[-600:]!r}"))
    finally:
        if (data / "postmaster.pid").exists():
            subprocess.run(["pg_ctl", "-D", str(data), "-m", "immediate", "stop"], env=ENV, stdout=subprocess.DEVNULL)
        shutil.rmtree(folder, ignore_errors=True)
    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
