#!/usr/bin/env python3
"""CI fixture: an app with known problems. Pass the endpoints its tests cover, and `--rows N` for the
size of the test data. Values are sent as literals, next to private text and comments."""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import psycopg

SECRET, EMAIL, NAME = "sk_live_51_PLANTED", "alice.private@corp.example", "Müller 日本語 ✅"
COLUMNS = ", ".join(
    f'"orders"."{c}"' for c in ("id", "user_id", "referrer_user_id", "status", "total_cents", "created_at")
)


def loop(cur: Any, parent: str, child: str) -> None:
    for row in cur.execute(parent).fetchall():
        cur.execute(child, (row[0],)).fetchall()


def items(cur: Any, rows: int) -> None:
    loop(
        cur,
        f"SELECT id /* {EMAIL} */ FROM orders WHERE user_id = {rows + 1} AND status <> '{NAME}' ORDER BY id LIMIT {rows}",
        f"SELECT id FROM order_items WHERE order_id = %s AND '{SECRET}' <> '{rows}' -- {NAME}",
    )


def events(cur: Any, rows: int) -> None:
    loop(
        cur,
        f"SELECT id FROM orders ORDER BY id LIMIT {rows}",
        "SELECT id, event_type FROM shipping_events WHERE order_id = %s",
    )


def picked(cur: Any, rows: int) -> None:
    """The number of values in the query depends on the test data."""
    ids = ", ".join(str(n) for n in range(1, rows + 1))
    loop(cur, f"SELECT id FROM orders WHERE id IN ({ids})", "SELECT qty FROM order_items WHERE order_id = %s")


def long_a(cur: Any, rows: int) -> None:
    loop(
        cur,
        f'SELECT {COLUMNS} FROM "orders" WHERE "orders"."id" > 100 ORDER BY "orders"."id" LIMIT {rows}',
        "SELECT price_cents FROM order_items WHERE order_id = %s",
    )


def long_b(cur: Any, rows: int) -> None:
    """Differs from `long_a` only after the first 110 characters."""
    loop(
        cur,
        f'SELECT {COLUMNS} FROM "orders" WHERE "orders"."user_id" = 77 ORDER BY "orders"."id" LIMIT {rows}',
        "SELECT price_cents FROM order_items WHERE order_id = %s",
    )


def export_users(cur: Any, rows: int) -> None:
    cur.execute(f"SELECT id, email FROM users WHERE email <> '{EMAIL}' AND id <= {1000 + rows}").fetchall()


def export_products(cur: Any, rows: int) -> None:
    cur.execute(f"SELECT id, name FROM products WHERE id <= {1000 + rows}").fetchall()


def lock(cur: Any, rows: int) -> None:
    """A dangerous migration on a table from before the run, undone again."""
    with cur.connection.transaction(force_rollback=True):
        cur.execute(f"CREATE INDEX legacy_app_{rows} ON users (tier)")


ENDPOINTS = {f.__name__: f for f in (items, events, picked, long_a, long_b, export_users, export_products, lock)}


def call(name: str, rows: int) -> None:
    url = os.environ["DATABASE_URL"]
    with psycopg.connect(url, autocommit=True, cursor_factory=psycopg.ClientCursor) as conn:
        ENDPOINTS[name](conn.cursor(), rows)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("endpoints", nargs="*")
    parser.add_argument("--rows", type=int, default=9)
    parser.add_argument("--parallel", action="store_true")
    parser.add_argument("--exit", type=int, default=0)
    args = parser.parse_args()
    if mark := os.environ.get("RAN_MARK"):
        open(mark, "w").close()
    with ThreadPoolExecutor(8 if args.parallel else 1) as pool:
        list(pool.map(lambda name: call(name, args.rows), args.endpoints))
    return args.exit


if __name__ == "__main__":
    sys.exit(main())
