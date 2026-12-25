"""The workload of tests/ci_gate_tls_test.py for one Python driver: an N+1, then two dangerous locks.

    DATABASE_URL=... python tests/drivers/tls_app.py psycopg|psycopg2|asyncpg

Prints which of the two connections were encrypted: the client's own, and the one that PostgreSQL sees."""
import asyncio
import json
import os
import sys

URL = os.environ["DATABASE_URL"]
PARENTS = "SELECT id FROM parents ORDER BY id LIMIT 8"
CHILDREN = "SELECT id, note FROM children WHERE parent_id = {} ORDER BY id"
LOCKS = ["CREATE INDEX children_note ON children (note)", "ALTER TABLE children ALTER COLUMN note SET NOT NULL"]
SERVER_TLS = "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"


def with_libpq(connect, ssl_in_use) -> dict:
    conn = connect(URL)
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute(SERVER_TLS)
    server = cur.fetchone()[0]
    cur.execute(PARENTS)
    for (parent,) in cur.fetchall():
        cur.execute(CHILDREN.format("%s"), (parent,))
        assert len(cur.fetchall()) == 2
    for sql in LOCKS:
        cur.execute(sql)
    return {"client_tls": bool(ssl_in_use(conn)), "server_tls": server}


async def with_asyncpg() -> dict:
    import asyncpg

    conn = await asyncpg.connect(URL)
    server = await conn.fetchval(SERVER_TLS)
    for row in await conn.fetch(PARENTS):
        assert len(await conn.fetch(CHILDREN.format("$1"), row["id"])) == 2
    for sql in LOCKS:
        await conn.execute(sql)
    client = conn._transport.get_extra_info("ssl_object") is not None
    await conn.close()
    return {"client_tls": client, "server_tls": server}


def main() -> None:
    driver = sys.argv[1]
    if driver == "asyncpg":
        result = asyncio.run(with_asyncpg())
    elif driver == "psycopg":
        import psycopg

        result = with_libpq(psycopg.connect, lambda conn: conn.pgconn.ssl_in_use)
    else:
        import psycopg2

        result = with_libpq(psycopg2.connect, lambda conn: conn.info.ssl_in_use)
    print("RESULT " + json.dumps(result))


main()
