#!/usr/bin/env python3
"""CI fixture: a SELECT without LIMIT that returns 1,050 rows (`--limit` runs the bounded version)."""

from __future__ import annotations

import os
import sys

import psycopg


def main() -> int:
    bound = " LIMIT 1050" if "--limit" in sys.argv else ""
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("SELECT id, email FROM users WHERE id <= %s ORDER BY id" + bound, (1050,))
        rows = cur.fetchall()
    assert len(rows) == 1050, len(rows)
    print(f"export endpoint OK: {len(rows)} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
