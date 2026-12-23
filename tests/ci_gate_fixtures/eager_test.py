#!/usr/bin/env python3
"""CI fixture: eager-loaded endpoint (2 queries total, no N+1). Connects via DATABASE_URL,
which `rowtrap ci-gate` rewrites to point at its passive audit tap."""

from __future__ import annotations

import os
import sys

import psycopg


def main() -> int:
    url = os.environ["DATABASE_URL"]
    tap_port = os.environ.get("ROWTRAP_PORT")
    if tap_port is None or f":{tap_port}/" not in url:
        print(f"DATABASE_URL was not rewritten to the Rowtrap tap: {url}", file=sys.stderr)
        return 1
    with psycopg.connect(url, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM orders WHERE user_id = %s ORDER BY id LIMIT 50", (34,))
        order_ids = [r[0] for r in cur.fetchall()]
        cur.execute(
            "SELECT order_id, id, product_id, qty FROM order_items "
            "WHERE order_id = ANY(%s) ORDER BY order_id, id",
            (order_ids,),
        )
        items = cur.fetchall()
    assert len(order_ids) == 50 and len(items) == 250, (len(order_ids), len(items))
    print(f"eager endpoint OK: {len(order_ids)} orders, {len(items)} items in 2 queries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
