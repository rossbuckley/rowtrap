#!/usr/bin/env python3
"""CI fixture: an N+1 loop that does slow work (30 ms) on every row between queries."""

from __future__ import annotations

import os
import sys
import time

import psycopg


def main() -> int:
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM orders WHERE user_id = %s ORDER BY id LIMIT 6", (37,))
        order_ids = [r[0] for r in cur.fetchall()]
        for oid in order_ids:
            cur.execute("SELECT id, product_id, qty FROM order_items WHERE order_id = %s ORDER BY id", (oid,))
            cur.fetchall()
            time.sleep(0.030)
    assert len(order_ids) == 6, len(order_ids)
    print("slow endpoint OK: 6 orders in 7 queries, 30 ms of work per order")
    return 0


if __name__ == "__main__":
    sys.exit(main())
