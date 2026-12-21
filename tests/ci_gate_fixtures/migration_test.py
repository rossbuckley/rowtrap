#!/usr/bin/env python3
"""CI fixture: a migration on an existing table. `unsafe` takes dangerous locks, `safe` does the same
work without them. It only touches its own schema and removes it afterwards."""

from __future__ import annotations

import os
import sys

import psycopg

SCHEMA = "stride_gate_fixture"
UNSAFE = [
    f"CREATE INDEX idx_t_ref ON {SCHEMA}.t (ref)",
    f"ALTER TABLE {SCHEMA}.t ADD CONSTRAINT fk_ref FOREIGN KEY (ref) REFERENCES {SCHEMA}.r (id)",
    f"ALTER TABLE {SCHEMA}.t ADD CONSTRAINT ref_positive CHECK (ref > 0)",
    f"ALTER TABLE {SCHEMA}.t ALTER COLUMN ref TYPE bigint",
    f"DROP INDEX {SCHEMA}.idx_t_ref",
]
SAFE = [
    f"CREATE INDEX CONCURRENTLY idx_t_ref ON {SCHEMA}.t (ref)",
    f"ALTER TABLE {SCHEMA}.t ADD CONSTRAINT fk_ref FOREIGN KEY (ref) REFERENCES {SCHEMA}.r (id) NOT VALID",
    f"ALTER TABLE {SCHEMA}.t ADD CONSTRAINT ref_positive CHECK (ref > 0) NOT VALID",
    f"ALTER TABLE {SCHEMA}.t VALIDATE CONSTRAINT fk_ref",
    f"DROP INDEX CONCURRENTLY {SCHEMA}.idx_t_ref",
]
# A new table and its index in one transaction: nobody else can be waiting on it.
NEW_TABLE = [
    "BEGIN",
    f"CREATE TABLE {SCHEMA}.fresh (id int PRIMARY KEY, a int)",
    f"CREATE INDEX idx_fresh_a ON {SCHEMA}.fresh (a)",
    "COMMIT",
]


def main() -> int:
    steps = {"unsafe": UNSAFE, "safe": SAFE + NEW_TABLE}[sys.argv[1]]
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
        conn.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
        conn.execute(f"CREATE SCHEMA {SCHEMA}")
        try:
            conn.execute(f"CREATE TABLE {SCHEMA}.r (id int PRIMARY KEY)")
            conn.execute(f"CREATE TABLE {SCHEMA}.t (id int PRIMARY KEY, ref int)")
            for sql in steps:
                conn.execute(sql)
        finally:
            conn.execute(f"DROP SCHEMA {SCHEMA} CASCADE")
    print(f"{sys.argv[1]} migration OK: {len(steps)} statements")
    return 0


if __name__ == "__main__":
    sys.exit(main())
