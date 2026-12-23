#!/usr/bin/env python3
"""
Python psycopg v3 Multi-Format Wire Verification (Text + Binary format=1).
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from typing import Any

import psycopg

PG_HOST = os.environ.get("PGHOST", "127.0.0.1")
VANILLA_PORT = int(os.environ.get("VANILLA_PORT", "5432"))
ROWTRAP_PORT = int(os.environ.get("ROWTRAP_PORT", "6432"))
PG_USER = os.environ.get("PGUSER", "postgres")
PG_PASS = os.environ.get("PGPASSWORD")
PG_DB = os.environ.get("PGDATABASE", "rowtrap")
METRICS_URL = os.environ.get("ROWTRAP_METRICS_URL", "http://127.0.0.1:9432")


def dsn(port: int) -> str:
    base = f"host={PG_HOST} port={port} user={PG_USER} dbname={PG_DB}"
    return f"{base} password={PG_PASS}" if PG_PASS else base


def reset_metrics() -> None:
    req = urllib.request.Request(f"{METRICS_URL}/metrics/reset", method="POST")
    urllib.request.urlopen(req, timeout=5).read()


def get_metrics() -> dict[str, Any]:
    with urllib.request.urlopen(f"{METRICS_URL}/metrics", timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_psycopg_suite(port: int, binary_mode: bool, do_reset: bool) -> dict[str, Any]:
    placeholder = "%b" if binary_mode else "%s"
    with psycopg.connect(dsn(port), autocommit=True) as conn:
        if do_reset:
            reset_metrics()
        with conn.cursor(binary=binary_mode) as cur:
            cur.execute(
                f"SELECT id, status, total_cents FROM orders WHERE user_id = {placeholder} ORDER BY id LIMIT 50",
                (51,),
            )
            orders = cur.fetchall()
            assert len(orders) == 50

            n_plus_one = []
            top2_list = []
            for oid, status, total in orders:
                cur.execute(
                    f"SELECT id, order_id, product_id, qty, price_cents "
                    f"FROM order_items WHERE order_id = {placeholder} ORDER BY id",
                    (oid,),
                )
                n_plus_one.append((oid, status, total, cur.fetchall()))

                cur.execute(
                    f"SELECT id, order_id, price_cents FROM order_items "
                    f"WHERE order_id = {placeholder} ORDER BY price_cents DESC, id ASC LIMIT 2",
                    (oid,),
                )
                t2 = cur.fetchall()
                assert len(t2) == 2
                top2_list.append((oid, t2))

            cur.execute("SELECT id FROM orders WHERE id BETWEEN 49951 AND 50000 ORDER BY id")
            edge_oids = [r[0] for r in cur.fetchall()]
            empty_res = []
            zeros = 0
            for eid in edge_oids:
                cur.execute(
                    f"SELECT id, qty, price_cents FROM order_items WHERE order_id = {placeholder} ORDER BY id",
                    (eid,),
                )
                rows = cur.fetchall()
                if not rows:
                    zeros += 1
                empty_res.append((eid, rows))
            assert zeros == 15
            return {"n1": n_plus_one, "top2": top2_list, "empty": empty_res}


def main() -> int:
    for binary_mode, label in [(False, "Extended Text format=0"), (True, "Extended Binary format=1")]:
        v = run_psycopg_suite(VANILLA_PORT, binary_mode, False)
        s = run_psycopg_suite(ROWTRAP_PORT, binary_mode, True)
        m = get_metrics()
        assert v == s, f"psycopg v3 ({label}) diverged!"
        assert m["backend_queries_total"] <= 18, f"expected <= 18 backend queries, got {m}"
        assert m["negative_cache_hits_total"] >= 14, f"expected >= 14 negative hits, got {m}"
        print(
            f"[PASS] Python ({sys.version.split()[0]}) psycopg {psycopg.__version__} [{label}] | "
            f"100.0% bit-for-bit match | queries collapsed "
            f"{m['frontend_queries_total']} -> {m['backend_queries_total']} "
            f"({m['query_reduction_pct']:.1f}% reduction, negative_hits={m['negative_cache_hits_total']})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
