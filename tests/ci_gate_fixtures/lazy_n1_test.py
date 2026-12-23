#!/usr/bin/env python3
"""CI fixture: lazy-loaded endpoint with an N+1 waterfall (1 parent + 50 child queries).
Functionally correct (the test passes), but `rowtrap ci-gate --max-n1-chains 0` must block it."""

from __future__ import annotations

import os
import sys

import psycopg


def main() -> int:
    url = os.environ["DATABASE_URL"]
    with psycopg.connect(url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM orders WHERE user_id = %s ORDER BY id LIMIT 50", (35,))
        order_ids = [r[0] for r in cur.fetchall()]
        total_items = 0
        for oid in order_ids:
            cur.execute(
                "SELECT id, product_id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                (oid,),
            )
            total_items += len(cur.fetchall())
    assert len(order_ids) == 50 and total_items == 250, (len(order_ids), total_items)
    print(f"lazy endpoint OK: {len(order_ids)} orders, {total_items} items in {1 + len(order_ids)} queries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
