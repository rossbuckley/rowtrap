#!/usr/bin/env python3
"""CI fixture: queries spread over the connections of a pool. Pass the scenarios to run."""

from __future__ import annotations

import itertools
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
import contextlib
from typing import Any, Iterable

import psycopg
from psycopg.conninfo import make_conninfo

SECRET, NAME = "sk_live_51_PLANTED", "Müller 日本語 ✅"
BOOKS = "SELECT * FROM books WHERE author_id = %s"
TRACE = itertools.count(1)


def commented(sql: str) -> str:
    """The comment that $SQL_COMMENTS asks for: every query's trace id differs, as with a real tracer."""
    trace = f"00-{next(TRACE):032x}-{SECRET}-01"
    match os.environ.get("SQL_COMMENTS"):
        case "sqlcommenter":
            return f"{sql} /*controller='authors',action='books',file='app%2Fviews.py',line='42',route='%2Fauthors',traceparent='{trace}',user='{NAME}'*/"
        case "marginalia":
            return f"/*application:Library,controller:authors,action:books,request_id:{trace}*/ {sql}"
        case "plain":
            return f"SELECT /* app/views.py:42 */ {sql.removeprefix('SELECT ')} -- {trace}"
    return sql


class Pool:
    """Connections 1..n, all open at the same time. Calls name the connection they use."""

    def __init__(self, stack: Any, size: int, **conninfo: str) -> None:
        url = make_conninfo(os.environ["DATABASE_URL"], **conninfo)
        self.conns = [stack.enter_context(psycopg.connect(url, autocommit=True)) for _ in range(size)]

    def run(self, conn: int, sql: str, *params: Any) -> list[Any]:
        return self.conns[conn - 1].execute(commented(sql).replace("%2F", "%%2F") if params else commented(sql), params or None).fetchall()

    def spread(self, sql: str, keys: Iterable[Any], conns: Iterable[int], *more: Any) -> None:
        """Runs `sql` once per key, in parallel, dealing the keys out to `conns` in turn."""
        conns = list(conns)
        shares: dict[int, list[Any]] = {}
        for i, key in enumerate(keys):
            shares.setdefault(conns[i % len(conns)], []).append(key)
        with ThreadPoolExecutor(len(conns)) as threads:
            list(threads.map(lambda c: [self.run(c, sql, k, *more) for k in shares.get(c, [])], conns))


def pooled(s: Any) -> None:
    """Parent on connection 1, one child query for each row on connections 2 to 4."""
    pool = Pool(s, 4)
    ids = [r[0] for r in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 9")]
    pool.spread(BOOKS, ids, (2, 3, 4))


def pooled_min(s: Any) -> None:
    """The smallest N+1: 3 rows, one child on each connection, and one of them is the parent's."""
    pool = Pool(s, 3)
    ids = [r[0] for r in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 3")]
    pool.spread(BOOKS, ids, (1, 2, 3))


def pooled_shared(s: Any) -> None:
    """The parent's connection takes part in the loop as well: `Promise.all` over a pool."""
    pool = Pool(s, 3)
    ids = [r[0] for r in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 20")]
    pool.spread(BOOKS, ids, (1, 2, 3))


def pooled_two(s: Any) -> None:
    pool = Pool(s, 4)
    pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 2")
    pool.spread(BOOKS, (1, 2), (2, 3))


def pooled_again(s: Any) -> None:
    """A pool that has been used: other tables' ids and the same parent query on every connection."""
    pool = Pool(s, 4)
    for conn in (1, 2, 3, 4):
        pool.run(conn, "SELECT id FROM tags ORDER BY id LIMIT 9")
        pool.run(conn, "SELECT id, author_id FROM books ORDER BY id LIMIT 9")
    time.sleep(0.7)
    ids = [r[0] for r in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 9")]
    pool.spread(BOOKS, ids, (2, 3, 4))


def many_to_one(s: Any) -> None:
    pool = Pool(s, 4)
    ids = [r[1] for r in pool.run(1, "SELECT id, author_id FROM books ORDER BY id LIMIT 6")]
    pool.spread("SELECT name FROM authors WHERE id = %s", ids, (2, 3, 4))


def uuid_role(s: Any) -> None:
    """A foreign key named after its role, with keys that cannot collide."""
    pool = Pool(s, 4)
    ids = [r[0] for r in pool.run(1, "SELECT id FROM accounts ORDER BY id")]
    pool.spread("SELECT id FROM invoices WHERE payer_id = %s", ids, (2, 3, 4))


def _requests(s: Any, listing: str, reread: str, conns: Iterable[int] = (1, 2, 3, 4)) -> None:
    """A list, then requests that each load their own row again, as sign-in checks do."""
    pool = Pool(s, 4)
    ids = [r[0] for r in pool.run(1, listing)]
    pool.spread(reread, ids * 4, conns)


ACCOUNT = "SELECT id FROM accounts WHERE id = %s"


def reread_uuid(s: Any) -> None:
    _requests(s, "SELECT id FROM accounts ORDER BY id", ACCOUNT)


def reread_small_ids(s: Any) -> None:
    _requests(s, "SELECT id FROM authors ORDER BY id LIMIT 6", "SELECT name FROM authors WHERE id = %s")


def reread_named_key(s: Any) -> None:
    """`user.user_id`, the way Umami names its keys."""
    _requests(s, "SELECT member_id FROM member ORDER BY 1", "SELECT member_id FROM member WHERE member_id = %s")


def reread_alias(s: Any) -> None:
    """SQLAlchemy can select `accounts.id AS accounts_id`."""
    _requests(s, "SELECT accounts.id AS accounts_id FROM accounts ORDER BY 1", ACCOUNT)


def reread_held(s: Any) -> None:
    _requests(s, "SELECT id FROM accounts ORDER BY id", ACCOUNT, (2,))


def reread_single(s: Any) -> None:
    pool = Pool(s, 1)
    for (account,) in pool.run(1, "SELECT id FROM accounts ORDER BY id"):
        pool.run(1, ACCOUNT, account)


def tree_down(s: Any) -> None:
    pool = Pool(s, 4)
    ids = [r[0] for r in pool.run(1, "SELECT id FROM categories WHERE parent_id IS NULL ORDER BY id")]
    pool.spread("SELECT id FROM categories WHERE parent_id = %s", ids, (2, 3, 4))


def tree_up(s: Any) -> None:
    pool = Pool(s, 4)
    ids = [r[1] for r in pool.run(1, "SELECT id, parent_id FROM categories WHERE parent_id IS NOT NULL ORDER BY id")]
    pool.spread("SELECT id FROM categories WHERE id = %s", ids, (2, 3, 4))


def cheap_and_slow(s: Any) -> None:
    """Many fast child queries, then a few slow ones."""
    pool = Pool(s, 1)
    for (author,) in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 20"):
        pool.run(1, BOOKS, author)
    pool.run(1, "SELECT pg_sleep(0.2)")
    for (group,) in pool.run(1, GROUPS):
        pool.run(1, SLOW, group)


def overlap(s: Any) -> None:
    pooled(s)
    pooled_shared(s)


def held(s: Any) -> None:
    """Go's `for rows.Next() { db.Query(...) }`: connection 1 waits, all children use connection 2."""
    pool = Pool(s, 2)
    for (author,) in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 6"):
        pool.run(2, BOOKS, author)


def held_then_busy(s: Any) -> None:
    held(s)
    pool = Pool(s, 1)
    pool.run(1, BOOKS, 1)


def reconnect(s: Any) -> None:
    """No pool at all: a new connection for each query."""
    for i in range(6):
        with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
            if i == 0:
                conn.execute("SELECT id FROM authors ORDER BY id LIMIT 5").fetchall()
            else:
                conn.execute(BOOKS, (i,)).fetchall()


def pooled_private(s: Any) -> None:
    pool = Pool(s, 4)
    ids = [r[0] for r in pool.run(1, f"SELECT id FROM authors WHERE name <> '{NAME}' /* {SECRET} */ ORDER BY id LIMIT 7")]
    pool.spread(f"SELECT id FROM books WHERE author_id = %s AND title <> '{SECRET}' -- {NAME}", ids, (2, 3, 4))


def single(s: Any) -> None:
    pool = Pool(s, 1)
    for (author,) in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 9"):
        pool.run(1, BOOKS, author)


def _loop(s: Any, sql: str, each: Any = lambda conn, author: None) -> None:
    pool = Pool(s, 1)
    pool.conns[0].execute("CREATE TEMP TABLE seen (id int)")
    for (author,) in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 9"):
        pool.run(1, sql, author)
        each(pool.conns[0], author)


def locking(s: Any) -> None:
    _loop(s, BOOKS + " FOR UPDATE")


def locking_no_key(s: Any) -> None:
    _loop(s, BOOKS + " FOR NO KEY UPDATE")


def volatile(s: Any) -> None:
    _loop(s, "SELECT id, random() FROM books WHERE author_id = %s")


def saving(s: Any) -> None:
    """Each pass saves something."""
    _loop(s, BOOKS, lambda conn, author: conn.execute("INSERT INTO seen VALUES (%s)", [author]))


def committing(s: Any) -> None:
    """Each pass has its own transaction."""

    def each(conn: Any, author: int) -> None:
        with conn.transaction():
            conn.execute("UPDATE seen SET id = id")

    _loop(s, BOOKS, each)


def no_parent(s: Any) -> None:
    """The ids do not come from the database."""
    pool = Pool(s, 1)
    for author in range(1, 10):
        pool.run(1, BOOKS, author)


def no_parent_tests(s: Any) -> None:
    """Three tests with four lookups each, rolled back in between."""
    pool = Pool(s, 1)
    for author in range(1, 13):
        pool.run(1, BOOKS, author)
        if author % 4 == 0:
            pool.conns[0].execute("BEGIN")
            pool.conns[0].execute("ROLLBACK")


def eager(s: Any) -> None:
    pool = Pool(s, 4)
    ids = [r[0] for r in pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 9")]
    pool.run(2, "SELECT * FROM books WHERE author_id = ANY(%s)", ids)


def workers(s: Any) -> None:
    """Two unrelated workers at the same time. Both see ids 1 to 5, neither has an N+1."""
    pool = Pool(s, 4)

    def catalogue() -> None:
        for _ in range(20):
            pool.run(1, "SELECT id FROM tags ORDER BY id LIMIT 5")
            pool.run(2, "SELECT id, name FROM dcim_interface ORDER BY id LIMIT 5")

    def library() -> None:
        for _ in range(4):
            for author in (1, 2, 3, 4, 5):
                pool.run(3 + author % 2, BOOKS, author)
                pool.run(3 + author % 2, "SELECT id FROM invoices WHERE number = %s", author)

    with ThreadPoolExecutor(2) as threads:
        for job in [threads.submit(catalogue), threads.submit(library)]:
            job.result()


def role_small_ids(s: Any) -> None:
    """`assigned_object_id` could point to any table, so other connections' ids prove nothing."""
    pool = Pool(s, 4)
    pool.run(1, "SELECT id FROM tags ORDER BY id LIMIT 5")
    pool.spread("SELECT id FROM ipam_ipaddress WHERE assigned_object_id = %s", (1, 2, 3, 4, 5), (2, 3, 4))


def seconds_apart(s: Any) -> None:
    pool = Pool(s, 4)
    pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 5")
    time.sleep(1)
    pool.spread(BOOKS, (1, 2, 3, 4, 5), (2, 3, 4))


def busy_app(s: Any) -> None:
    """One author's page is opened again and again. That must not keep the list of authors alive."""
    pool = Pool(s, 4)
    pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 5")
    for i in range(10):
        pool.run(1 + i % 4, "SELECT title FROM books WHERE author_id = %s", 1)
        time.sleep(0.1)
    pool.spread(BOOKS, (1, 2, 3, 4, 5), (2, 3, 4))


def slow_loop(s: Any) -> None:
    pool = Pool(s, 4)
    for i, (author,) in enumerate(pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 6")):
        pool.run(2 + i % 3, BOOKS, author)
        time.sleep(0.15)


def other_database(s: Any) -> None:
    pool, other = Pool(s, 1), Pool(s, 3, dbname=os.environ["OTHER_DB"])
    pool.run(1, "SELECT id FROM authors ORDER BY id LIMIT 5")
    other.spread(BOOKS, (1, 2, 3, 4, 5), (1, 2, 3))


def _netbox(s: Any, first: str, second: str, child: str = "assigned_object_id") -> None:
    pool = Pool(s, 1)
    pool.run(1, first)
    pool.run(1, second)
    for i in (1, 2, 3, 4, 5):
        pool.run(1, f"SELECT id FROM ipam_ipaddress WHERE {child} = %s", i)


GROUPS = "SELECT id FROM ipam_fhrpgroup ORDER BY id LIMIT 5"
SLOW = "SELECT count(*) FROM ipam_ipaddress i CROSS JOIN generate_series(1, 20000) g WHERE i.group_id = %s"


def netbox_recent(s: Any) -> None:
    _netbox(s, "SELECT id FROM dcim_interface ORDER BY id LIMIT 5", GROUPS)


def netbox_fit(s: Any) -> None:
    """The unrelated table is read last, and holds far more ids than the loop asks for."""
    _netbox(s, GROUPS, "SELECT id FROM dcim_interface ORDER BY id LIMIT 40")


def netbox_name(s: Any) -> None:
    """The unrelated table is read last and fits as well, but the column is called `group_id`."""
    _netbox(s, GROUPS, "SELECT id FROM dcim_interface ORDER BY id LIMIT 5", "group_id")


SCENARIOS = {name: f for name, f in globals().items() if callable(f) and getattr(f, "__module__", "") == __name__ and name.islower() and name[0] != "_" and name != "commented"}


if __name__ == "__main__":
    for scenario in sys.argv[1:]:
        with contextlib.ExitStack() as stack:
            SCENARIOS[scenario](stack)
