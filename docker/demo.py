#!/usr/bin/env python3
"""Rowtrap playground demo: run the unmodified SQLAlchemy ORM endpoint from tests/orm_benchmark.py
back-to-back through a zero-rewrite 2 ms tap (baseline) and through Rowtrap (2 ms), verify the JSON
responses are byte-identical to PostgreSQL queried directly, and print the side-by-side result."""

from __future__ import annotations

import json
import os
import socket
import statistics
import sys
import time
import urllib.request
from urllib.parse import urlparse

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from orm_benchmark import render_user_orders_endpoint

DIRECT = os.environ["DIRECT_DSN"]
BASELINE = os.environ["BASELINE_DSN"]
ROWTRAP = os.environ["ROWTRAP_DSN"]
METRICS = os.environ["ROWTRAP_METRICS_URL"]
USERS = list(range(1, 1 + int(os.environ.get("DEMO_USERS", "5"))))
WARMUP_USER = 100


def wait_for(dsn: str, timeout_s: float = 60.0) -> None:
    u = urlparse(dsn.replace("postgresql+psycopg", "postgresql"))
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((u.hostname, u.port or 5432), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise SystemExit(f"timed out waiting for {u.hostname}:{u.port}")


def http_json(url: str, method: str = "GET") -> dict:
    req = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())


def run(dsn: str, reset_metrics: bool = False) -> tuple[list[str], list[float]]:
    engine = create_engine(dsn, isolation_level="AUTOCOMMIT")
    bodies: list[str] = []
    lats: list[float] = []
    try:
        with engine.connect() as conn:
            with Session(bind=conn) as s:
                render_user_orders_endpoint(s, WARMUP_USER)
            conn.exec_driver_sql("SET application_name = 'rowtrap_demo'")
            if reset_metrics:
                http_json(f"{METRICS}/metrics/reset", "POST")
            for uid in USERS:
                t0 = time.perf_counter()
                with Session(bind=conn) as s:
                    bodies.append(render_user_orders_endpoint(s, uid))
                lats.append((time.perf_counter() - t0) * 1000.0)
    finally:
        engine.dispose()
    return bodies, lats


def main() -> int:
    for dsn in (DIRECT, BASELINE, ROWTRAP):
        wait_for(dsn)
    t_start = time.perf_counter()
    direct, _ = run(DIRECT)
    base, base_lat = run(BASELINE)
    strd, strd_lat = run(ROWTRAP, reset_metrics=True)
    m = http_json(f"{METRICS}/metrics")
    total_s = time.perf_counter() - t_start

    identical = direct == base == strd
    fe, be = m["frontend_queries_total"], m["backend_queries_total"]
    n = len(USERS)
    b50, s50 = statistics.median(base_lat), statistics.median(strd_lat)
    line = "=" * 78
    print(line)
    print(" ROWTRAP PLAYGROUND: unmodified SQLAlchemy 2 ORM endpoint, 2 ms simulated RTT")
    print(line)
    print(f" Cold users                 : {n} (user_ids {USERS[0]}..{USERS[-1]})")
    verdict = f"YES ({n}/{n} responses byte-for-byte)" if identical else "NO"
    print(f" JSON identical to direct PG: {verdict}")
    print(f" Queries per request        : {fe / n:.1f} sent by the ORM -> {be / n:.1f} reach PostgreSQL via Rowtrap")
    print(f" Backend query reduction    : {m['query_reduction_pct']:.1f}% ({m['collapse_ratio']:.2f}x collapse)")
    print(f" p50 latency, baseline tap  : {b50:8.1f} ms  (zero rewrite, same 2 ms RTT)")
    print(f" p50 latency, Rowtrap        : {s50:8.1f} ms")
    print(f" p50 speedup                : {b50 / max(s50, 0.001):8.1f}x")
    print(f" Demo wall-clock            : {total_s:8.1f} s")
    print(line)
    if not identical:
        print("FAIL: responses differ", file=sys.stderr)
        return 1
    if m["batch_queries_total"] < 1 or be >= fe:
        print(f"FAIL: expected query collapse, got {fe} -> {be}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
