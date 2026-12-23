#!/usr/bin/env python3
"""CI fixture: an N+1 below a parent query Rowtrap's SQL parser cannot read (Django's
`filter(fk__in=qs1.union(qs2))`). The passive gate must still report it."""

from __future__ import annotations

import os
import sys

import psycopg

PARENT = """SELECT "orders"."id" FROM "orders" WHERE "orders"."user_id" IN (
    (SELECT "U0"."id" FROM "users" "U0" WHERE "U0"."id" = %s)
    UNION (SELECT "U0"."id" FROM "users" "U0" WHERE "U0"."id" = %s)) ORDER BY "orders"."id" LIMIT 50"""


def run(url: str) -> list[tuple[int, list[tuple[int, int, int]]]]:
    with psycopg.connect(url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute(PARENT, (36, 36))
        out = []
        for (order_id,) in cur.fetchall():
            cur.execute("SELECT id, product_id, qty FROM order_items WHERE order_id = %s ORDER BY id", (order_id,))
            out.append((order_id, cur.fetchall()))
    return out


if __name__ == "__main__":
    orders = run(os.environ["DATABASE_URL"])
    assert len(orders) == 50, len(orders)
    print("union parent endpoint OK: 50 orders in 51 queries")
    sys.exit(0)
