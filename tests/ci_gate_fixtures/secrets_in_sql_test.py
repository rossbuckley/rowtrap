#!/usr/bin/env python3
"""CI fixture: flagged queries full of private values and non-ASCII text, sent as literals the way
Django's psycopg backend does. None of these values may appear in any STRIDE output."""

from __future__ import annotations

import os
import sys

import psycopg

SECRET, EMAIL, CARD = "sk_live_51_PLANTED", "alice.private@corp.example", 4111222233334444
NAMES = "Müller 日本語 ✅"
T = "stride_gate_secrets"


def main() -> int:
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True, cursor_factory=psycopg.ClientCursor) as conn:
        cur = conn.cursor()
        cur.execute("SELECT id FROM orders WHERE user_id = %s AND %s <> %s ORDER BY id LIMIT 6", (38, NAMES, EMAIL))
        for (order_id,) in cur.fetchall():
            cur.execute("SELECT id FROM order_items WHERE %s <> %s AND order_id = %s", (SECRET, NAMES, order_id))
            cur.fetchall()
        cur.execute(
            f"SELECT id /* {EMAIL} */ FROM users WHERE email <> %s AND id <> %s AND email <> E'{SECRET}' AND id <= 150 -- {NAMES}",
            (NAMES, CARD),
        )
        cur.fetchall()
        cur.execute(f"DROP TABLE IF EXISTS {T}")
        cur.execute(f"CREATE TABLE {T} (größe text)")
        cur.execute(f"ALTER TABLE {T} ADD CONSTRAINT c CHECK (größe NOT IN ('{SECRET}', '{EMAIL}', $${NAMES}$$, '{CARD}'))")
        cur.execute(f"DROP TABLE {T}")
    print("secrets fixture OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
