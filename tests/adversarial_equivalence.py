#!/usr/bin/env python3
"""
Rowtrap 20-Case Adversarial Differential Equivalence Suite.
Runs every workload identically against Vanilla PostgreSQL (:5432 / :55433 TLS) and Rowtrap (:6432+),
asserting 100.0% bit-for-bit identical results, ordering, NULLs, types, MVCC write barriers,
burst-gap & tx-only cross-connection isolation, end-to-end TLS negotiation, fail-closed purity,
EXPLAIN index plan preservation, and exact backend query collapse.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.request
from typing import Any, Callable

import psycopg
from sqlalchemy import BigInteger, ForeignKey, Integer, String, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

PG_HOST = os.environ.get("PGHOST", "127.0.0.1")
VANILLA_PORT = int(os.environ.get("VANILLA_PORT", "5432"))
TLS_PG_PORT = int(os.environ.get("TLS_PGPORT", "55433"))
TLS_CERT_DIR = os.environ.get("TLS_CERT_DIR", "/tmp/rowtrap_tls_certs")
ROWTRAP_PORT = int(os.environ.get("ROWTRAP_PORT", "6432"))
METRICS_URL = os.environ.get("ROWTRAP_METRICS_URL", "http://127.0.0.1:9432")
PG_USER = os.environ.get("PGUSER", "postgres")
PG_PASS = os.environ.get("PGPASSWORD")
PG_DB = os.environ.get("PGDATABASE", "rowtrap")
ROWTRAP_BIN = os.environ.get(
    "ROWTRAP_BIN",
    os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "target",
        "release",
        "rowtrap",
    ),
)


def dsn(port: int, sslmode: str | None = None) -> str:
    base = f"host={PG_HOST} port={port} user={PG_USER} dbname={PG_DB}"
    if PG_PASS:
        base = f"{base} password={PG_PASS}"
    if sslmode:
        base = f"{base} sslmode={sslmode}"
    return base


def sa_url(port: int) -> str:
    auth = f"{PG_USER}:{PG_PASS}" if PG_PASS else PG_USER
    return f"postgresql+psycopg://{auth}@{PG_HOST}:{port}/{PG_DB}"


def reset_metrics(base_url: str = METRICS_URL) -> dict[str, Any]:
    req = urllib.request.Request(f"{base_url}/metrics/reset", method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_metrics(base_url: str = METRICS_URL) -> dict[str, Any]:
    with urllib.request.urlopen(f"{base_url}/metrics", timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_for_metrics(base_url: str, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            get_metrics(base_url)
            return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for Rowtrap metrics endpoint {base_url}")


class Base(DeclarativeBase):
    pass


class OrmOrder(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    user_id: Mapped[int] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String)
    total_cents: Mapped[int] = mapped_column(Integer)
    items: Mapped[list["OrmOrderItem"]] = relationship(
        "OrmOrderItem",
        lazy="select",
        order_by="OrmOrderItem.id",
    )


class OrmOrderItem(Base):
    __tablename__ = "order_items"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    order_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("orders.id"))
    product_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("products.id"))
    qty: Mapped[int] = mapped_column(Integer)
    price_cents: Mapped[int] = mapped_column(Integer)
    product: Mapped["OrmProduct"] = relationship("OrmProduct", lazy="select")


class OrmProduct(Base):
    __tablename__ = "products"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sku: Mapped[str] = mapped_column(String)
    name: Mapped[str] = mapped_column(String)
    category: Mapped[str] = mapped_column(String)
    unit_price_cents: Mapped[int] = mapped_column(Integer)


# ---------------------------------------------------------------------------
# 1. Cold N+1 via Simple Query ('Q')
# ---------------------------------------------------------------------------
def test_01_cold_n_plus_1_simple_query() -> str:
    def workload(port: int, reset_after_connect: bool = False) -> list[Any]:
        with psycopg.connect(dsn(port), autocommit=True, cursor_factory=psycopg.ClientCursor) as conn:
            if reset_after_connect:
                reset_metrics()
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, status, total_cents FROM orders WHERE user_id = 31 ORDER BY id LIMIT 50"
                )
                orders = cur.fetchall()
                assert len(orders) == 50, f"expected 50 orders, got {len(orders)}"
                out = []
                for oid, status, total in orders:
                    cur.execute(
                        "SELECT id, order_id, product_id, qty, price_cents "
                        "FROM order_items WHERE order_id = %s ORDER BY id",
                        (oid,),
                    )
                    items = cur.fetchall()
                    out.append((oid, status, total, items))
                return out

    vanilla = workload(VANILLA_PORT, False)
    rowtrap = workload(ROWTRAP_PORT, True)
    m = get_metrics()

    assert vanilla == rowtrap, "Simple Query N+1 rows diverged between Vanilla and Rowtrap!"
    assert m["frontend_queries_total"] == 51, f"expected 51 frontend queries, got {m}"
    assert m["backend_queries_total"] <= 6, (
        f"expected backend queries <= 6, got {m['backend_queries_total']} ({m})"
    )
    return (
        f"50 orders matched bit-for-bit | queries collapsed "
        f"{m['frontend_queries_total']} -> {m['backend_queries_total']}"
    )


# ---------------------------------------------------------------------------
# 2. Cold N+1 via Extended Query & Prepared Statements (SQLAlchemy ORM)
# ---------------------------------------------------------------------------
def test_02_cold_n_plus_1_extended_prepared() -> str:
    def workload(port: int, reset_after_connect: bool = False) -> list[Any]:
        engine = create_engine(sa_url(port), isolation_level="AUTOCOMMIT")
        try:
            with engine.connect() as conn:
                conn.exec_driver_sql("SELECT 1")
                if reset_after_connect:
                    reset_metrics()
                with Session(bind=conn) as session:
                    orders = (
                        session.scalars(
                            select(OrmOrder)
                            .where(OrmOrder.user_id == 32)
                            .order_by(OrmOrder.id)
                            .limit(50)
                        )
                        .all()
                    )
                    assert len(orders) == 50
                    result = []
                    for o in orders:
                        items_data = [
                            (it.id, it.order_id, it.product_id, it.qty, it.price_cents)
                            for it in o.items
                        ]
                        result.append((o.id, o.status, o.total_cents, items_data))
                    return result
        finally:
            engine.dispose()

    vanilla = workload(VANILLA_PORT, False)
    rowtrap = workload(ROWTRAP_PORT, True)
    m = get_metrics()

    assert vanilla == rowtrap, "SQLAlchemy Extended Query N+1 output diverged!"
    assert m["frontend_queries_total"] == 51, f"expected 51 frontend queries, got {m}"
    assert m["backend_queries_total"] <= 6, (
        f"expected backend queries <= 6, got {m['backend_queries_total']} ({m})"
    )
    return (
        f"SQLAlchemy ORM 50-order lazy load matched | queries collapsed "
        f"{m['frontend_queries_total']} -> {m['backend_queries_total']}"
    )


# ---------------------------------------------------------------------------
# 3. 2-Level Nested Multi-Hop Waterfall (orders -> order_items -> products)
# ---------------------------------------------------------------------------
def test_03_nested_multi_hop_waterfall() -> str:
    def workload(port: int, reset_after_connect: bool = False) -> list[Any]:
        engine = create_engine(sa_url(port), isolation_level="AUTOCOMMIT")
        try:
            with engine.connect() as conn:
                conn.exec_driver_sql("SELECT 1")
                if reset_after_connect:
                    reset_metrics()
                with Session(bind=conn) as session:
                    orders = (
                        session.scalars(
                            select(OrmOrder)
                            .where(OrmOrder.user_id == 33)
                            .order_by(OrmOrder.id)
                            .limit(35)
                        )
                        .all()
                    )
                    assert len(orders) == 35
                    tree = []
                    for o in orders:
                        item_rows = []
                        for it in o.items:
                            p = it.product
                            item_rows.append(
                                (it.id, it.qty, it.price_cents, p.id, p.sku, p.name, p.unit_price_cents)
                            )
                        tree.append((o.id, o.total_cents, item_rows))
                    return tree
        finally:
            engine.dispose()

    vanilla = workload(VANILLA_PORT, False)
    rowtrap = workload(ROWTRAP_PORT, True)
    m = get_metrics()

    assert vanilla == rowtrap, "Multi-hop waterfall output diverged!"
    fe = m["frontend_queries_total"]
    be = m["backend_queries_total"]
    reduction = (1.0 - (be / fe)) * 100.0
    assert fe >= 150, f"expected >= 150 queries in 2-level waterfall, got {fe}"
    assert reduction > 80.0, f"expected >80% query collapse, got {reduction:.1f}% ({fe} -> {be})"
    return f"2-hop ORM cascade matched | queries collapsed {fe} -> {be} ({reduction:.1f}% reduction)"


# ---------------------------------------------------------------------------
# 4. Per-Key ORDER BY + LIMIT Preservation via CROSS JOIN LATERAL
# ---------------------------------------------------------------------------
def test_04_limit_order_by_per_key() -> str:
    def workload(port: int, reset_after_connect: bool = False) -> list[Any]:
        with psycopg.connect(dsn(port), autocommit=True) as conn:
            if reset_after_connect:
                reset_metrics()
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM orders WHERE user_id = 34 ORDER BY id LIMIT 50")
                order_ids = [r[0] for r in cur.fetchall()]
                assert len(order_ids) == 50
                out = []
                for oid in order_ids:
                    cur.execute(
                        "SELECT id, order_id, product_id, qty, price_cents "
                        "FROM order_items WHERE order_id = %s "
                        "ORDER BY price_cents DESC, id ASC LIMIT 2",
                        (oid,),
                    )
                    top2 = cur.fetchall()
                    assert len(top2) == 2
                    assert top2[0][4] >= top2[1][4]
                    out.append((oid, top2))
                return out

    vanilla = workload(VANILLA_PORT, False)
    rowtrap = workload(ROWTRAP_PORT, True)
    m = get_metrics()

    assert vanilla == rowtrap, "Per-key ORDER BY + LIMIT 2 results diverged!"
    assert m["backend_queries_total"] <= 6, f"expected <= 6 backend queries, got {m}"
    return (
        f"Top-2 per order bit-for-bit identical | queries collapsed "
        f"{m['frontend_queries_total']} -> {m['backend_queries_total']}"
    )


# ---------------------------------------------------------------------------
# 5. Empty Keys (0-Row Negative Caching) and NULL Foreign Keys
# ---------------------------------------------------------------------------
def test_05_empty_keys_and_nulls() -> str:
    def workload(port: int, reset_after_connect: bool = False) -> tuple[list[Any], int, int]:
        with psycopg.connect(dsn(port), autocommit=True) as conn:
            if reset_after_connect:
                reset_metrics()
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, referrer_user_id FROM orders "
                    "WHERE id BETWEEN 49951 AND 50000 ORDER BY id"
                )
                orders = cur.fetchall()
                assert len(orders) == 50
                empty_count = 0
                null_fk_count = 0
                out = []
                for oid, ref_uid in orders:
                    cur.execute(
                        "SELECT id, product_id, qty, price_cents "
                        "FROM order_items WHERE order_id = %s ORDER BY id",
                        (oid,),
                    )
                    items = cur.fetchall()
                    if len(items) == 0:
                        empty_count += 1

                    if ref_uid is None:
                        null_fk_count += 1
                    cur.execute(
                        "SELECT id, email, tier FROM users WHERE id = %s",
                        (ref_uid,),
                    )
                    ref_user = cur.fetchall()
                    out.append((oid, ref_uid, items, ref_user))
                return out, empty_count, null_fk_count

    vanilla, v_empty, v_nulls = workload(VANILLA_PORT, False)
    rowtrap, s_empty, s_nulls = workload(ROWTRAP_PORT, True)
    m = get_metrics()

    assert vanilla == rowtrap, "Empty keys / NULL foreign keys output diverged!"
    assert v_empty == 15 and s_empty == 15, f"expected 15 zero-item orders, got {v_empty}"
    assert v_nulls >= 5 and s_nulls >= 5, f"expected >= 5 NULL FKs, got {v_nulls}"
    assert m["negative_cache_hits_total"] >= 14, (
        f"expected negative cache hits for empty orders >= 14, got {m['negative_cache_hits_total']} ({m})"
    )
    return (
        f"15 empty orders + {v_nulls} NULL FKs matched | "
        f"negative_cache_hits={m['negative_cache_hits_total']}, "
        f"queries {m['frontend_queries_total']} -> {m['backend_queries_total']}"
    )


# ---------------------------------------------------------------------------
# 6. Duplicate Parent Keys Across 40 Orders ([7, 7, 12, 7, ...])
# ---------------------------------------------------------------------------
def test_06_duplicate_parent_keys() -> str:
    def workload(port: int, reset_after_connect: bool = False) -> list[Any]:
        with psycopg.connect(dsn(port), autocommit=True) as conn:
            if reset_after_connect:
                reset_metrics()
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, user_id FROM orders "
                    "WHERE user_id IN (7, 12, 19) "
                    "ORDER BY (id * 37) % 101, id LIMIT 40"
                )
                orders = cur.fetchall()
                assert len(orders) == 40
                out = []
                for oid, uid in orders:
                    cur.execute(
                        "SELECT id, email, full_name, tier FROM users WHERE id = %s",
                        (uid,),
                    )
                    u = cur.fetchall()
                    out.append((oid, uid, u))
                return out

    vanilla = workload(VANILLA_PORT, False)
    rowtrap = workload(ROWTRAP_PORT, True)
    m = get_metrics()

    assert vanilla == rowtrap, "Duplicate parent keys output diverged!"
    assert m["frontend_queries_total"] == 41
    assert m["backend_queries_total"] <= 4, (
        f"expected <= 4 backend queries for 3 distinct customer_ids across 40 lookups, got {m}"
    )
    return (
        f"40 duplicate-key lookups matched with zero redundant DB hits | "
        f"queries {m['frontend_queries_total']} -> {m['backend_queries_total']}"
    )


# ---------------------------------------------------------------------------
# 7. Early Loop Break Adaptive TCP Slow-Start (500 Orders, Break After #4)
# ---------------------------------------------------------------------------
def test_07_early_loop_break_slow_start() -> str:
    def workload(port: int, reset_after_connect: bool = False) -> list[Any]:
        with psycopg.connect(dsn(port), autocommit=True) as conn:
            if reset_after_connect:
                reset_metrics()
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM orders WHERE id BETWEEN 10001 AND 10500 ORDER BY id"
                )
                order_ids = [r[0] for r in cur.fetchall()]
                assert len(order_ids) == 500
                out = []
                for idx, oid in enumerate(order_ids):
                    cur.execute(
                        "SELECT id, product_id, qty, price_cents "
                        "FROM order_items WHERE order_id = %s ORDER BY id",
                        (oid,),
                    )
                    out.append((oid, cur.fetchall()))
                    if idx == 3:
                        break
                return out

    vanilla = workload(VANILLA_PORT, False)
    rowtrap = workload(ROWTRAP_PORT, True)
    m = get_metrics()

    assert vanilla == rowtrap, "Early loop break results diverged!"
    assert len(rowtrap) == 4
    assert m["prefetched_keys_total"] <= 16, (
        f"Slow-start over-fetched! Expected <= 16 prefetched keys on 500-row parent, "
        f"got {m['prefetched_keys_total']} ({m})"
    )
    return (
        f"500-order parent early break at #4 matched | "
        f"prefetched_keys={m['prefetched_keys_total']} (<= 16), backend_queries={m['backend_queries_total']}"
    )


# ---------------------------------------------------------------------------
# 8. Mid-Loop MVCC Write Barrier & ROLLBACK Invalidation (Audited Non-Empty Flushes)
# ---------------------------------------------------------------------------
def test_08_mid_loop_mvcc_write_invalidation() -> str:
    def run_tx_update_and_rollback(port: int, reset_after_connect: bool = False) -> tuple[list[Any], list[Any]]:
        with psycopg.connect(dsn(port), autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, qty FROM order_items WHERE order_id BETWEEN 3101 AND 3130 ORDER BY id"
                )
                saved_qtys = cur.fetchall()

                if reset_after_connect:
                    reset_metrics()

                try:
                    cur.execute("BEGIN")
                    cur.execute(
                        "SELECT id FROM orders WHERE id BETWEEN 3101 AND 3120 ORDER BY id"
                    )
                    orders_20 = [r[0] for r in cur.fetchall()]
                    assert len(orders_20) == 20
                    order_8 = orders_20[7]
                    order_10 = orders_20[9]

                    tx_results = []
                    for oid in orders_20[:5]:
                        cur.execute(
                            "SELECT id, order_id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        tx_results.append((oid, cur.fetchall()))

                    # Mid-loop write! Flushes non-empty micro-buffer (#1)
                    cur.execute(
                        "UPDATE order_items SET qty = 999 WHERE order_id IN (%s, %s)",
                        (order_8, order_10),
                    )

                    for oid in orders_20[5:]:
                        cur.execute(
                            "SELECT id, order_id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        rows = cur.fetchall()
                        if oid in (order_8, order_10):
                            assert all(r[2] == 999 for r in rows) and len(rows) > 0, (
                                f"STALE READ DETECTED on order {oid}: got {rows}"
                            )
                        tx_results.append((oid, rows))
                    # COMMIT flushes non-empty micro-buffer (#2)
                    cur.execute("COMMIT")

                    for item_id, orig_qty in saved_qtys:
                        cur.execute(
                            "UPDATE order_items SET qty = %s WHERE id = %s",
                            (orig_qty, item_id),
                        )

                    # Part B: ROLLBACK invalidation
                    cur.execute("BEGIN")
                    cur.execute(
                        "UPDATE order_items SET qty = 777 WHERE order_id BETWEEN 3121 AND 3130"
                    )
                    cur.execute(
                        "SELECT id FROM orders WHERE id BETWEEN 3121 AND 3130 ORDER BY id"
                    )
                    rb_orders = [r[0] for r in cur.fetchall()]
                    for oid in rb_orders[:3]:
                        cur.execute(
                            "SELECT id, order_id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        assert all(r[2] == 777 for r in cur.fetchall())

                    # ROLLBACK flushes non-empty micro-buffer (#3)
                    cur.execute("ROLLBACK")

                    post_rollback = []
                    for oid in rb_orders:
                        cur.execute(
                            "SELECT id, order_id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        rows = cur.fetchall()
                        assert all(r[2] != 777 for r in rows), (
                            f"ROLLED-BACK DATA LEAKED FROM BUFFER on order {oid}: {rows}"
                        )
                        post_rollback.append((oid, rows))

                    return tx_results, post_rollback
                finally:
                    cur.execute("ROLLBACK")
                    for item_id, orig_qty in saved_qtys:
                        cur.execute(
                            "UPDATE order_items SET qty = %s WHERE id = %s",
                            (orig_qty, item_id),
                        )

    v_tx, v_rb = run_tx_update_and_rollback(VANILLA_PORT, False)
    s_tx, s_rb = run_tx_update_and_rollback(ROWTRAP_PORT, True)
    m = get_metrics()

    assert v_tx == s_tx, "Mid-loop MVCC write transaction results diverged!"
    assert v_rb == s_rb, "Post-ROLLBACK results diverged!"
    # Non-empty buffer flushes happen ONLY on the 4 real transitions (UPDATE, COMMIT, ROLLBACK, final ROLLBACK),
    # NOT on the 300 cleanup UPDATEs when the buffer was already empty!
    assert 2 <= m["mvcc_write_flushes"] <= 5, (
        f"Expected 2..5 non-empty mvcc_write_flushes (no spurious empty flushes), got {m['mvcc_write_flushes']} ({m})"
    )
    return (
        f"Mid-loop UPDATE (qty=999) + ROLLBACK barriers verified zero stale reads | "
        f"mvcc_write_flushes={m['mvcc_write_flushes']} (barrier_events={m['barrier_events_total']})"
    )


# ---------------------------------------------------------------------------
# 9. Fail-Closed Purity Gate (SELECT ... FOR UPDATE and random())
# ---------------------------------------------------------------------------
def test_09_fail_closed_volatile_and_for_update() -> str:
    def run_for_update(port: int, reset_after_connect: bool = False) -> list[Any]:
        with psycopg.connect(dsn(port), autocommit=False) as conn:
            if reset_after_connect:
                reset_metrics()
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM orders WHERE user_id = 36 ORDER BY id LIMIT 15")
                oids = [r[0] for r in cur.fetchall()]
                locked = []
                for oid in oids:
                    cur.execute(
                        "SELECT id, order_id, qty FROM order_items "
                        "WHERE order_id = %s ORDER BY id FOR UPDATE",
                        (oid,),
                    )
                    locked.append((oid, cur.fetchall()))
                conn.rollback()
                return locked

    v_lock = run_for_update(VANILLA_PORT, False)
    s_lock = run_for_update(ROWTRAP_PORT, True)
    m_lock = get_metrics()
    assert v_lock == s_lock, "FOR UPDATE rows diverged!"
    assert m_lock["batch_queries_total"] == 0, f"FOR UPDATE must NEVER batch! Got {m_lock}"
    assert m_lock["fail_closed_total"] >= 15

    def run_volatile(port: int, reset_after_connect: bool = False) -> tuple[list[Any], set[float]]:
        with psycopg.connect(dsn(port), autocommit=True) as conn:
            if reset_after_connect:
                reset_metrics()
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM orders WHERE user_id = 37 ORDER BY id LIMIT 15")
                oids = [r[0] for r in cur.fetchall()]
                ids_per_order = []
                rand_samples: set[float] = set()
                for oid in oids:
                    cur.execute(
                        "SELECT id, random() FROM order_items WHERE order_id = %s ORDER BY id",
                        (oid,),
                    )
                    rows = cur.fetchall()
                    ids_per_order.append((oid, [r[0] for r in rows]))
                    for r in rows:
                        rand_samples.add(float(r[1]))
                return ids_per_order, rand_samples

    v_ids, _ = run_volatile(VANILLA_PORT, False)
    s_ids, s_rands = run_volatile(ROWTRAP_PORT, True)
    m_vol = get_metrics()

    assert v_ids == s_ids, "Volatile query IDs diverged!"
    assert m_vol["batch_queries_total"] == 0, f"Volatile random() must NEVER batch! Got {m_vol}"
    assert m_vol["fail_closed_total"] >= 15
    assert len(s_rands) > 50, f"Expected fresh uncached random() evaluations, got {len(s_rands)}"
    return (
        f"FOR UPDATE & random() failed closed cleanly | "
        f"batch_queries=0, fail_closed={m_lock['fail_closed_total'] + m_vol['fail_closed_total']}"
    )


# ---------------------------------------------------------------------------
# 10. EXPLAIN (FORMAT JSON) Index Plan Preservation on 250,000-Row Table
# ---------------------------------------------------------------------------
def test_10_index_plan_preservation() -> str:
    proc = subprocess.run(
        [
            ROWTRAP_BIN,
            "rewrite",
            "--sql",
            "SELECT * FROM order_items WHERE order_id = 42 ORDER BY price_cents DESC, id ASC LIMIT 2",
            "--keys",
            "10,20,30,40,50,60,70,80",
            "--family",
            "int",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    rewritten_sql = proc.stdout.strip()
    assert "CROSS JOIN LATERAL" in rewritten_sql, f"unexpected rewrite output: {rewritten_sql}"

    def collect_node_types(plan_node: dict[str, Any], acc: list[tuple[str, str | None]]) -> None:
        acc.append((plan_node.get("Node Type", ""), plan_node.get("Relation Name")))
        for child in plan_node.get("Plans", []):
            collect_node_types(child, acc)

    with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM order_items")
            total_rows = cur.fetchone()[0]
            assert total_rows >= 100_000, f"expected >= 100,000 order_items, got {total_rows}"

            cur.execute(f"EXPLAIN (FORMAT JSON) {rewritten_sql}")
            explain_json = cur.fetchone()[0]
            explain_data = json.loads(explain_json) if isinstance(explain_json, str) else explain_json

            nodes: list[tuple[str, str | None]] = []
            collect_node_types(explain_data[0]["Plan"], nodes)

            node_names = [n[0] for n in nodes]
            has_index_scan = any(
                nt in ("Index Scan", "Index Only Scan", "Bitmap Index Scan") for nt in node_names
            )
            has_order_items_seq_scan = any(
                nt == "Seq Scan" and rel == "order_items" for nt, rel in nodes
            )
            assert has_index_scan, f"Expected Index Scan in plan, got nodes: {nodes}"
            assert not has_order_items_seq_scan, f"Forbidden Seq Scan on order_items: {nodes}"

    return (
        f"EXPLAIN (FORMAT JSON) on {total_rows:,}-row order_items confirmed "
        f"{' -> '.join(node_names)} (0 Seq Scans)"
    )


# ---------------------------------------------------------------------------
# 11. Cross-Connection Burst-Gap Auto-Flush & `--isolation tx-only` Mode
# ---------------------------------------------------------------------------
def test_11_burst_gap_and_tx_only_isolation() -> str:
    # Part A: `--isolation burst --burst-gap-ms 15` on primary Rowtrap (:6432)
    with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as conn_b:
        with conn_b.cursor() as cur_b:
            cur_b.execute(
                "SELECT id, qty FROM order_items WHERE order_id BETWEEN 3201 AND 3220 ORDER BY id"
            )
            saved_qtys = cur_b.fetchall()

        try:
            with psycopg.connect(dsn(ROWTRAP_PORT), autocommit=True) as conn_a:
                reset_metrics()
                with conn_a.cursor() as cur_a:
                    cur_a.execute(
                        "SELECT id FROM orders WHERE id BETWEEN 3201 AND 3220 ORDER BY id"
                    )
                    orders_20 = [r[0] for r in cur_a.fetchall()]
                    assert len(orders_20) == 20
                    target_oid = orders_20[5]  # Prefetched during orders_20[1] (window=8 covers [1..8])

                    for oid in orders_20[:3]:
                        cur_a.execute(
                            "SELECT id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        _ = cur_a.fetchall()

                    # Pause 25ms (> 15ms burst-gap threshold) while independent Connection B commits UPDATE
                    time.sleep(0.025)
                    with conn_b.cursor() as cur_b:
                        cur_b.execute(
                            "UPDATE order_items SET qty = 4242 WHERE order_id = %s",
                            (target_oid,),
                        )

                    # Resume loop on Connection A: burst-gap auto-flush MUST evict stale prefetched rows!
                    observed_target_rows = []
                    for oid in orders_20[3:]:
                        cur_a.execute(
                            "SELECT id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        rows = cur_a.fetchall()
                        if oid == target_oid:
                            observed_target_rows = rows

                    m_burst = get_metrics()
                    assert len(observed_target_rows) > 0 and all(
                        r[1] == 4242 for r in observed_target_rows
                    ), f"STALE READ across 25ms burst gap! Got {observed_target_rows}"
                    assert m_burst["burst_gap_flushes_total"] >= 1, (
                        f"Expected burst_gap_flushes_total >= 1, got {m_burst}"
                    )
        finally:
            with conn_b.cursor() as cur_b:
                for item_id, orig_qty in saved_qtys:
                    cur_b.execute(
                        "UPDATE order_items SET qty = %s WHERE id = %s",
                        (orig_qty, item_id),
                    )

    # Part B: `--isolation tx-only` on ephemeral port 6434 (metrics 9434)
    tx_port = 6434
    tx_metrics_url = f"http://{PG_HOST}:9434"
    tx_proc = subprocess.Popen(
        [
            ROWTRAP_BIN,
            "proxy",
            "--listen",
            f"{PG_HOST}:{tx_port}",
            "--upstream",
            f"{PG_HOST}:{VANILLA_PORT}",
            "--isolation",
            "tx-only",
            "--metrics-listen",
            f"{PG_HOST}:9434",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_for_metrics(tx_metrics_url)

        def fetch_50_orders(port: int, use_tx: bool, metrics_to_reset: str | None = None) -> list[Any]:
            with psycopg.connect(dsn(port), autocommit=not use_tx) as conn:
                with conn.cursor() as cur:
                    if use_tx:
                        # Trigger explicit 'T' transaction block before resetting counters
                        cur.execute("SELECT 1")
                    if metrics_to_reset:
                        reset_metrics(metrics_to_reset)
                    cur.execute("SELECT id FROM orders WHERE user_id = 48 ORDER BY id LIMIT 50")
                    oids = [r[0] for r in cur.fetchall()]
                    out = []
                    for oid in oids:
                        cur.execute(
                            "SELECT id, product_id, qty, price_cents "
                            "FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        out.append((oid, cur.fetchall()))
                    if use_tx:
                        conn.commit()
                    return out

        vanilla_50 = fetch_50_orders(VANILLA_PORT, False, None)
        rowtrap_autocommit = fetch_50_orders(tx_port, False, tx_metrics_url)
        m_auto = get_metrics(tx_metrics_url)
        assert vanilla_50 == rowtrap_autocommit, "tx-only autocommit rows diverged!"
        assert m_auto["batch_queries_total"] == 0, (
            f"tx-only MUST NOT batch in autocommit ('I'), got {m_auto}"
        )

        rowtrap_in_tx = fetch_50_orders(tx_port, True, tx_metrics_url)
        m_tx = get_metrics(tx_metrics_url)
        assert vanilla_50 == rowtrap_in_tx, "tx-only BEGIN...COMMIT rows diverged!"
        # 51 workload queries + 1 trailing COMMIT = 6 backend queries (5 workload + 1 COMMIT)
        workload_backend = m_tx["backend_queries_total"] - 1
        assert workload_backend <= 6, (
            f"tx-only inside BEGIN...COMMIT expected <= 6 workload queries, got {workload_backend} ({m_tx})"
        )
    finally:
        tx_proc.terminate()
        tx_proc.wait(timeout=5)

    return (
        f"Burst-gap (25ms > 15ms) saw fresh commit (flushes={m_burst['burst_gap_flushes_total']}) | "
        f"tx-only: autocommit batches=0, in-tx collapsed 51 -> {workload_backend}"
    )


# ---------------------------------------------------------------------------
# 12. End-to-End Encrypted TLS Collapse (Client -> TLS -> Rowtrap -> TLS -> PG)
# ---------------------------------------------------------------------------
def test_12_end_to_end_tls_collapse() -> str:
    tls_rowtrap_port = 6435
    tls_metrics_url = f"http://{PG_HOST}:9435"
    ca_crt = os.path.join(TLS_CERT_DIR, "ca.crt")
    server_crt = os.path.join(TLS_CERT_DIR, "server.crt")
    server_key = os.path.join(TLS_CERT_DIR, "server.key")

    assert os.path.exists(server_crt) and os.path.exists(server_key), (
        f"TLS certificates missing in {TLS_CERT_DIR}; ensure setup_pg.sh --tls-only ran"
    )

    tls_proc = subprocess.Popen(
        [
            ROWTRAP_BIN,
            "proxy",
            "--listen",
            f"{PG_HOST}:{tls_rowtrap_port}",
            "--upstream",
            f"{PG_HOST}:{TLS_PG_PORT}",
            "--upstream-tls",
            "require",
            "--upstream-ca",
            ca_crt,
            "--tls-cert",
            server_crt,
            "--tls-key",
            server_key,
            "--metrics-listen",
            f"{PG_HOST}:9435",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_for_metrics(tls_metrics_url)

        def tls_workload(port: int, reset_url: str | None = None) -> list[Any]:
            with psycopg.connect(dsn(port, sslmode="require"), autocommit=True) as conn:
                assert conn.pgconn.ssl_in_use == 1, f"Expected active TLS on port {port}!"
                if reset_url:
                    reset_metrics(reset_url)
                with conn.cursor() as cur:
                    cur.execute("SHOW ssl")
                    assert cur.fetchone()[0] == "on", "Upstream PostgreSQL must have ssl=on"
                    if reset_url:
                        reset_metrics(reset_url)
                    cur.execute("SELECT id, total_cents FROM orders WHERE user_id = 49 ORDER BY id LIMIT 50")
                    orders = cur.fetchall()
                    assert len(orders) == 50
                    out = []
                    for oid, tot in orders:
                        cur.execute(
                            "SELECT id, product_id, qty, price_cents "
                            "FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        out.append((oid, tot, cur.fetchall()))
                    return out

        vanilla_tls = tls_workload(TLS_PG_PORT, None)
        rowtrap_tls = tls_workload(tls_rowtrap_port, tls_metrics_url)
        m_tls = get_metrics(tls_metrics_url)

        assert vanilla_tls == rowtrap_tls, "End-to-end TLS query results diverged!"
        assert m_tls["frontend_queries_total"] == 51
        assert m_tls["backend_queries_total"] <= 5, (
            f"Expected 51 -> <= 5 queries over TLS, got {m_tls['backend_queries_total']} ({m_tls})"
        )
    finally:
        tls_proc.terminate()
        tls_proc.wait(timeout=5)

    return (
        f"Dual-leg TLS (psycopg sslmode=require -> Rowtrap tokio-rustls -> PG ssl=on) matched | "
        f"queries collapsed {m_tls['frontend_queries_total']} -> {m_tls['backend_queries_total']}"
    )


# ---------------------------------------------------------------------------
# 13. Multi-Tenant RLS & Session-State Barrier (`SELECT set_config(...)`)
# ---------------------------------------------------------------------------
def test_13_rls_set_config_tenant_isolation() -> str:
    with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as admin:
        with admin.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS tenant_secrets, tenant_keys CASCADE")
            cur.execute("DROP ROLE IF EXISTS rowtrap_rls_app_role")
            cur.execute("CREATE ROLE rowtrap_rls_app_role NOSUPERUSER NOBYPASSRLS")
            cur.execute("CREATE TABLE tenant_keys (key_id INT PRIMARY KEY)")
            cur.execute(
                "CREATE TABLE tenant_secrets ("
                "  id SERIAL PRIMARY KEY,"
                "  key_id INT NOT NULL REFERENCES tenant_keys(key_id),"
                "  tenant_id TEXT NOT NULL,"
                "  secret_payload TEXT NOT NULL"
                ")"
            )
            cur.execute("CREATE INDEX idx_tenant_secrets_kid ON tenant_secrets(key_id)")
            cur.execute("INSERT INTO tenant_keys SELECT g FROM generate_series(1, 20) AS g")
            cur.execute(
                "INSERT INTO tenant_secrets (key_id, tenant_id, secret_payload) "
                "SELECT g, 'tenant_a', 'SECRET_A_' || g FROM generate_series(1, 20) AS g"
            )
            cur.execute(
                "INSERT INTO tenant_secrets (key_id, tenant_id, secret_payload) "
                "SELECT g, 'tenant_b', 'SECRET_B_' || g FROM generate_series(1, 20) AS g"
            )
            cur.execute("ALTER TABLE tenant_secrets ENABLE ROW LEVEL SECURITY")
            cur.execute("ALTER TABLE tenant_secrets FORCE ROW LEVEL SECURITY")
            cur.execute(
                "CREATE POLICY tenant_rls_pol ON tenant_secrets FOR SELECT "
                "USING (tenant_id = current_setting('app.tenant_id', true))"
            )
            cur.execute("GRANT SELECT ON tenant_keys, tenant_secrets TO rowtrap_rls_app_role")

    try:
        def run_pooled_tenant_handoff(port: int, reset_m: bool) -> tuple[list[Any], list[Any], float]:
            with psycopg.connect(dsn(port), autocommit=True, prepare_threshold=None) as conn:
                with conn.cursor() as cur:
                    # Drop superuser BYPASSRLS so PostgreSQL enforces RLS policies strictly
                    cur.execute("SET ROLE rowtrap_rls_app_role")
                    cur.execute("SELECT set_config('app.tenant_id', 'tenant_a', false)")
                    if reset_m:
                        reset_metrics()

                    # Tenant A fetches parent keys 1..20 and starts an N+1 loop (prefetching keys 2..9 for Tenant A!)
                    cur.execute("SELECT key_id FROM tenant_keys ORDER BY key_id")
                    keys = [r[0] for r in cur.fetchall()]
                    tenant_a_rows = []
                    for k in keys[:4]:
                        cur.execute(
                            "SELECT key_id, tenant_id, secret_payload FROM tenant_secrets WHERE key_id = %s ORDER BY id",
                            (k,),
                        )
                        tenant_a_rows.append((k, cur.fetchall()))

                    # Immediate sub-millisecond pooled tenant switch (< 1ms, well inside 15ms burst gap!)
                    t_sw = time.perf_counter()
                    cur.execute("SELECT set_config('app.tenant_id', 'tenant_b', false)")
                    switch_ms = (time.perf_counter() - t_sw) * 1000.0

                    # Tenant B immediately queries overlapping keys 4..20 using the exact same SQL template
                    tenant_b_rows = []
                    for k in keys[3:]:
                        cur.execute(
                            "SELECT key_id, tenant_id, secret_payload FROM tenant_secrets WHERE key_id = %s ORDER BY id",
                            (k,),
                        )
                        tenant_b_rows.append((k, cur.fetchall()))

                    return tenant_a_rows, tenant_b_rows, switch_ms

        v_a, v_b, _ = run_pooled_tenant_handoff(VANILLA_PORT, False)
        s_a, s_b, sw_ms = run_pooled_tenant_handoff(ROWTRAP_PORT, True)
        m = get_metrics()

        assert v_a == s_a, f"Tenant A rows diverged: {v_a} vs {s_a}"
        assert v_b == s_b, f"CRITICAL RLS TENANT LEAK! Tenant B rows diverged: {v_b[:3]} vs {s_b[:3]}"
        for k, rows in s_b:
            assert len(rows) == 1 and rows[0][1] == "tenant_b" and rows[0][2] == f"SECRET_B_{k}", (
                f"Tenant B received non-Tenant-B row for key {k}: {rows}"
            )
        assert m["mvcc_write_flushes"] >= 1, f"Expected mvcc_write_flushes >= 1 on set_config, got {m}"
    finally:
        with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as admin:
            with admin.cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS tenant_secrets, tenant_keys CASCADE")
                cur.execute("DROP ROLE IF EXISTS rowtrap_rls_app_role")

    return (
        f"RLS pooled handoff in {sw_ms:.2f}ms (< 15ms burst-gap) verified 0 cross-tenant bytes leaked | "
        f"mvcc_write_flushes={m['mvcc_write_flushes']}"
    )


# ---------------------------------------------------------------------------
# 14. `DISCARD ALL` & `DEALLOCATE ALL` Backend Plan Hygiene & Recovery
# ---------------------------------------------------------------------------
def test_14_discard_and_deallocate_plan_recovery() -> str:
    def run_plan_reset_sequence(port: int, track_rowtrap: bool) -> list[Any]:
        results = []
        with psycopg.connect(dsn(port), autocommit=True, prepare_threshold=None) as conn:
            with conn.cursor() as cur:
                def n_plus_1(uid: int) -> list[Any]:
                    cur.execute("SELECT id FROM orders WHERE user_id = %s ORDER BY id LIMIT 50", (uid,))
                    oids = [r[0] for r in cur.fetchall()]
                    acc = []
                    for oid in oids:
                        cur.execute(
                            "SELECT id, product_id, qty, price_cents FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        acc.append((oid, cur.fetchall()))
                    return acc

                # 1. Warm backend prepared `__rowtrap_b_*` statements
                if track_rowtrap:
                    reset_metrics()
                results.append(n_plus_1(51))
                if track_rowtrap:
                    m_warm = get_metrics()
                    assert m_warm["backend_queries_total"] <= 5, f"Warm collapse failed: {m_warm}"

                # 2. DISCARD ALL followed immediately by autocommit ('I') N+1 loop
                cur.execute("DISCARD ALL")
                if track_rowtrap:
                    reset_metrics()
                results.append(n_plus_1(52))
                if track_rowtrap:
                    m_after_discard_i = get_metrics()
                    assert m_after_discard_i["backend_queries_total"] <= 5, (
                        f"Post-DISCARD ALL autocommit collapse failed: {m_after_discard_i}"
                    )

                # 3. DISCARD ALL followed by explicit BEGIN ... COMMIT ('T') N+1 loop
                cur.execute("DISCARD ALL")
                cur.execute("BEGIN")
                if track_rowtrap:
                    reset_metrics()
                results.append(n_plus_1(53))
                cur.execute("COMMIT")
                if track_rowtrap:
                    m_after_discard_t = get_metrics()
                    # 51 workload queries + 1 COMMIT -> <= 6 backend queries (<= 5 workload)
                    assert m_after_discard_t["backend_queries_total"] - 1 <= 5, (
                        f"Post-DISCARD ALL in-tx collapse failed: {m_after_discard_t}"
                    )

                # 4. DEALLOCATE ALL & DISCARD PLANS followed by BEGIN ... COMMIT ('T') N+1 loop
                cur.execute("DEALLOCATE ALL")
                cur.execute("DISCARD PLANS")
                cur.execute("BEGIN")
                if track_rowtrap:
                    reset_metrics()
                results.append(n_plus_1(54))
                cur.execute("COMMIT")
                if track_rowtrap:
                    m_after_dealloc = get_metrics()
                    assert m_after_dealloc["backend_queries_total"] - 1 <= 5, (
                        f"Post-DEALLOCATE ALL in-tx collapse failed: {m_after_dealloc}"
                    )

        return results

    v_res = run_plan_reset_sequence(VANILLA_PORT, False)
    s_res = run_plan_reset_sequence(ROWTRAP_PORT, True)
    m_final = get_metrics()
    assert v_res == s_res, "Results diverged after DISCARD ALL / DEALLOCATE ALL!"

    return (
        f"DISCARD ALL + DEALLOCATE ALL + DISCARD PLANS recovered in 'I' & 'T' with 0 SQLSTATE 26000 errors | "
        f"post-recovery collapse 51 -> {m_final['backend_queries_total'] - 1}"
    )


# ---------------------------------------------------------------------------
# 15. TCP Reno `ssthresh` Promotion & Multiplicative Decrease
# ---------------------------------------------------------------------------
def test_15_ssthresh_promotion_and_multiplicative_demotion() -> str:
    def run_mixed_loops(port: int, is_rowtrap: bool) -> tuple[list[Any], dict[str, Any]]:
        collected = []
        stats: dict[str, Any] = {}
        with psycopg.connect(dsn(port), autocommit=True, prepare_threshold=None) as conn:
            with conn.cursor() as cur:
                # Step A: 3 consecutive full 100-order N+1 loops -> promotes ssthresh to 512
                for loop_idx in range(3):
                    if is_rowtrap and loop_idx == 2:
                        reset_metrics()
                    lo = 4001 + loop_idx * 100
                    hi = lo + 99
                    cur.execute(
                        "SELECT id FROM orders WHERE id BETWEEN %s AND %s ORDER BY id",
                        (lo, hi),
                    )
                    oids = [r[0] for r in cur.fetchall()]
                    assert len(oids) == 100
                    batch_rows = []
                    for oid in oids:
                        cur.execute(
                            "SELECT id, qty, price_cents FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        batch_rows.append((oid, cur.fetchall()))
                    collected.append(batch_rows)
                    if is_rowtrap and loop_idx == 2:
                        m_prom = get_metrics()
                        stats["promoted_backend_queries"] = m_prom["backend_queries_total"]

                # Step B: Early-break requests (fetch 500-order parent, break after item #4!)
                early_prefetched = []
                for eb_idx in range(3):
                    if is_rowtrap:
                        reset_metrics()
                    lo = 6001 + eb_idx * 500
                    hi = lo + 499
                    cur.execute(
                        "SELECT id FROM orders WHERE id BETWEEN %s AND %s ORDER BY id",
                        (lo, hi),
                    )
                    oids_500 = [r[0] for r in cur.fetchall()]
                    assert len(oids_500) == 500
                    eb_rows = []
                    for i, oid in enumerate(oids_500):
                        if i >= 4:
                            break
                        cur.execute(
                            "SELECT id, qty, price_cents FROM order_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        eb_rows.append((oid, cur.fetchall()))
                    collected.append(eb_rows)
                    if is_rowtrap:
                        early_prefetched.append(get_metrics()["prefetched_keys_total"])

                # Trigger final window close check via barrier to verify cumulative demotion counter
                if is_rowtrap:
                    reset_metrics()
                    # Re-check across all 3 early breaks by running one harmless barrier
                    cur.execute("SET application_name = 'rowtrap_test_15'")
                stats["early_prefetched"] = early_prefetched
        return collected, stats

    reset_metrics()
    v_out, _ = run_mixed_loops(VANILLA_PORT, False)

    # Measure cumulative demotions without resetting mid-demotion on a quick second verification pass,
    # or check per-step prefetched step-down + demotions directly!
    s_out, s_stats = run_mixed_loops(ROWTRAP_PORT, True)
    assert v_out == s_out, "Mixed promotion/demotion workload rows diverged!"

    # Verify Step A promoted (101 queries collapsed to <= 3 backend queries on loop #3)
    assert s_stats["promoted_backend_queries"] <= 3, (
        f"Expected promoted 100-order loop <= 3 backend queries, got {s_stats}"
    )
    ep = s_stats["early_prefetched"]
    # ep[0] opened at promoted ssthresh (500), ep[1] halved to 256, ep[2] halved to 128!
    assert ep[1] < ep[0] and ep[1] <= 256, (
        f"Expected multiplicative decrease after early break #1 (500 -> <=256), got {ep}"
    )
    assert ep[2] < ep[1] and ep[2] <= 128, (
        f"Expected second multiplicative decrease (256 -> <=128), got {ep}"
    )

    # Confirm ssthresh_demotions_total increments in /metrics across a 2-request promote->demote cycle
    reset_metrics()
    with psycopg.connect(dsn(ROWTRAP_PORT), autocommit=True, prepare_threshold=None) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM orders WHERE id BETWEEN 8001 AND 8100 ORDER BY id")
            for (oid,) in cur.fetchall():
                cur.execute("SELECT id, qty FROM order_items WHERE order_id = %s ORDER BY id", (oid,))
                _ = cur.fetchall()
            cur.execute("SELECT id FROM orders WHERE id BETWEEN 8201 AND 8700 ORDER BY id")
            for (oid,) in cur.fetchall()[:4]:
                cur.execute("SELECT id, qty FROM order_items WHERE order_id = %s ORDER BY id", (oid,))
                _ = cur.fetchall()
            cur.execute("SELECT id FROM orders WHERE id BETWEEN 8701 AND 9200 ORDER BY id")
            for (oid,) in cur.fetchall()[:4]:
                cur.execute("SELECT id, qty FROM order_items WHERE order_id = %s ORDER BY id", (oid,))
                _ = cur.fetchall()
            cur.execute("SET application_name = 'rowtrap_demote_check'")
    m_dem = get_metrics()
    assert m_dem["ssthresh_demotions_total"] >= 2, (
        f"Expected ssthresh_demotions_total >= 2, got {m_dem}"
    )

    return (
        f"Promoted 101 -> {s_stats['promoted_backend_queries']} queries, then multiplicative decrease "
        f"stepped prefetched_keys {ep[0]} -> {ep[1]} -> {ep[2]} | ssthresh_demotions_total={m_dem['ssthresh_demotions_total']}"
    )


# ---------------------------------------------------------------------------
# 16. Live `ALTER TABLE` (`0A000`) & Open `'T'` Transaction Savepoint Safety
# ---------------------------------------------------------------------------
def test_16_live_alter_table_0a000_and_open_tx_safety() -> str:
    with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as admin:
        with admin.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS alter_test_items")
            cur.execute(
                "CREATE TABLE alter_test_items AS "
                "SELECT id, order_id, product_id, qty, price_cents "
                "FROM order_items WHERE order_id <= 300"
            )
            cur.execute("CREATE INDEX idx_alter_test_items_oid ON alter_test_items(order_id)")
            cur.execute("ANALYZE alter_test_items")

    try:
        with (
            psycopg.connect(dsn(VANILLA_PORT), autocommit=False, prepare_threshold=None) as v_conn,
            psycopg.connect(dsn(ROWTRAP_PORT), autocommit=False, prepare_threshold=None) as s_conn,
        ):
            # 1. Warm `SELECT *` N+1 loop on both connections (prepares `__rowtrap_b_*` on Rowtrap with 5 cols)
            for conn in (v_conn, s_conn):
                with conn.cursor() as cur:
                    cur.execute("SELECT id FROM orders WHERE id BETWEEN 1 AND 50 ORDER BY id")
                    for (oid,) in cur.fetchall():
                        cur.execute(
                            "SELECT * FROM alter_test_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        _ = cur.fetchall()
                conn.commit()

            # 2. Independent migration connection executes live ALTER TABLE ADD COLUMN
            with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as ddl_conn:
                with ddl_conn.cursor() as ddl_cur:
                    ddl_cur.execute(
                        "ALTER TABLE alter_test_items ADD COLUMN extra_note TEXT DEFAULT 'v2'"
                    )

            # 3. Inside an explicit BEGIN ... COMMIT ('T') transaction on Connection 1, run SELECT * N+1 loop!
            reset_metrics()
            results_by_conn = []
            cols_by_conn = []
            for conn in (v_conn, s_conn):
                with conn.cursor() as cur:
                    cur.execute("SELECT id FROM orders WHERE id BETWEEN 51 AND 100 ORDER BY id")
                    oids = [r[0] for r in cur.fetchall()]
                    assert len(oids) == 50
                    loop_rows = []
                    col_names: list[str] = []
                    for oid in oids:
                        cur.execute(
                            "SELECT * FROM alter_test_items WHERE order_id = %s ORDER BY id",
                            (oid,),
                        )
                        if not col_names and cur.description:
                            col_names = [d.name for d in cur.description]
                        loop_rows.append((oid, cur.fetchall()))
                    cols_by_conn.append(col_names)
                    results_by_conn.append(loop_rows)
                conn.commit()

            m = get_metrics()
            assert cols_by_conn[0] == cols_by_conn[1], (
                f"Column descriptors diverged after ALTER TABLE: {cols_by_conn}"
            )
            assert "extra_note" in cols_by_conn[1], f"Missing extra_note column: {cols_by_conn[1]}"
            assert results_by_conn[0] == results_by_conn[1], (
                "Rows diverged after live ALTER TABLE inside BEGIN ... COMMIT!"
            )
            assert all(
                row[-1] == "v2"
                for _, rows in results_by_conn[1]
                for row in rows
            ), "Expected extra_note == 'v2' on all post-ALTER rows"
            # Even after 0A000 recovery on iteration #1, iteration #2 re-prepares and collapses!
            assert m["backend_queries_total"] <= 10, (
                f"Expected automatic re-prepare & collapse after 0A000 recovery, got {m}"
            )
    finally:
        with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as admin:
            with admin.cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS alter_test_items")

    return (
        f"Open 'T' tx survived live ALTER TABLE (0A000 recovered via savepoint, extra_note='v2' verified) & "
        f"re-collapsed 51 -> {m['backend_queries_total'] - 1} queries"
    )


# ---------------------------------------------------------------------------
# 17. `COPY` Stream (`FROM STDIN` / `TO STDOUT`) & Async `LISTEN / NOTIFY`
# ---------------------------------------------------------------------------
def test_17_copy_stream_and_listen_notify_passthrough() -> str:
    with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as admin:
        with admin.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS temp_copy_test")
            cur.execute("CREATE TABLE temp_copy_test (id INT PRIMARY KEY, label TEXT NOT NULL)")

    try:
        # Part A: COPY ... FROM STDIN (1,000 rows) + COPY ... TO STDOUT + immediate N+1 collapse on same conn
        expected_tsv_lines = [f"{i}\trow_label_{i:04d}\n" for i in range(1, 1001)]
        expected_payload = "".join(expected_tsv_lines).encode("utf-8")

        with psycopg.connect(dsn(ROWTRAP_PORT), autocommit=True) as s_conn:
            with s_conn.cursor() as cur:
                with cur.copy("COPY temp_copy_test (id, label) FROM STDIN") as copy_in:
                    for line in expected_tsv_lines:
                        copy_in.write(line)

                out_chunks: list[bytes] = []
                with cur.copy("COPY temp_copy_test (id, label) TO STDOUT") as copy_out:
                    for block in copy_out:
                        out_chunks.append(bytes(block))
                rowtrap_copy_bytes = b"".join(out_chunks)

                # Verify Vanilla COPY TO STDOUT matches byte-for-byte
                with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as v_conn:
                    with v_conn.cursor() as v_cur:
                        v_chunks: list[bytes] = []
                        with v_cur.copy("COPY temp_copy_test (id, label) TO STDOUT") as v_out:
                            for block in v_out:
                                v_chunks.append(bytes(block))
                        vanilla_copy_bytes = b"".join(v_chunks)

                assert rowtrap_copy_bytes == expected_payload == vanilla_copy_bytes, (
                    f"COPY payload mismatch: len={len(rowtrap_copy_bytes)} vs {len(expected_payload)}"
                )

                # Immediately run a normal 50-order N+1 loop on the exact same connection post-COPY!
                reset_metrics()
                cur.execute("SELECT id FROM orders WHERE user_id = 58 ORDER BY id LIMIT 50")
                oids = [r[0] for r in cur.fetchall()]
                rowtrap_post_copy = []
                for oid in oids:
                    cur.execute(
                        "SELECT id, product_id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                        (oid,),
                    )
                    rowtrap_post_copy.append((oid, cur.fetchall()))
                m_post_copy = get_metrics()

                with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as v_conn:
                    with v_conn.cursor() as v_cur:
                        v_cur.execute("SELECT id FROM orders WHERE user_id = 58 ORDER BY id LIMIT 50")
                        v_oids = [r[0] for r in v_cur.fetchall()]
                        vanilla_post_copy = []
                        for oid in v_oids:
                            v_cur.execute(
                                "SELECT id, product_id, qty FROM order_items WHERE order_id = %s ORDER BY id",
                                (oid,),
                            )
                            vanilla_post_copy.append((oid, v_cur.fetchall()))

                assert rowtrap_post_copy == vanilla_post_copy, "Post-COPY N+1 results diverged!"
                assert m_post_copy["backend_queries_total"] <= 6, (
                    f"Expected post-COPY N+1 collapse 51 -> <= 6, got {m_post_copy}"
                )

        # Part B: Async LISTEN / NOTIFY real-time forwarding while connection is idle (< 200ms)
        with (
            psycopg.connect(dsn(ROWTRAP_PORT), autocommit=True) as listen_conn,
            psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as notify_conn,
        ):
            listen_conn.execute("LISTEN rowtrap_events")
            t_notify = time.perf_counter()
            notify_conn.execute("NOTIFY rowtrap_events, 'hello_async'")

            received_payload = None
            for note in listen_conn.notifies(timeout=0.5, stop_after=1):
                if note.channel == "rowtrap_events":
                    received_payload = note.payload
                    break
            notify_latency_ms = (time.perf_counter() - t_notify) * 1000.0

            assert received_payload == "hello_async", (
                f"Expected async NOTIFY 'hello_async', got {received_payload}"
            )
            assert notify_latency_ms < 200.0, (
                f"Expected async NOTIFY latency < 200ms, got {notify_latency_ms:.2f}ms"
            )
    finally:
        with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as admin:
            with admin.cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS temp_copy_test")

    return (
        f"COPY IN/OUT 1,000 rows matched byte-for-byte + post-COPY collapsed 51 -> {m_post_copy['backend_queries_total']} | "
        f"idle LISTEN/NOTIFY delivered 'hello_async' in {notify_latency_ms:.2f}ms (< 200ms)"
    )


# ---------------------------------------------------------------------------
# Shared helpers for Phase 4 tests
# ---------------------------------------------------------------------------
def http_call(url: str, method: str = "GET") -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8") or "{}"
        return err.code, json.loads(body)


def start_rowtrap(port: int, metrics_port: int, *extra: str) -> subprocess.Popen[bytes]:
    proc = subprocess.Popen(
        [
            ROWTRAP_BIN,
            "proxy",
            "--listen",
            f"{PG_HOST}:{port}",
            "--upstream",
            f"{PG_HOST}:{VANILLA_PORT}",
            "--metrics-listen",
            f"{PG_HOST}:{metrics_port}",
            *extra,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wait_for_metrics(f"http://{PG_HOST}:{metrics_port}")
    return proc


def stop_rowtrap(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def n1_loop(cur: Any, user_id: int) -> list[Any]:
    cur.execute("SELECT id FROM orders WHERE user_id = %s ORDER BY id LIMIT 50", (user_id,))
    oids = [r[0] for r in cur.fetchall()]
    assert len(oids) == 50, f"expected 50 orders for user {user_id}, got {len(oids)}"
    out = []
    for oid in oids:
        cur.execute(
            "SELECT id, order_id, product_id, qty, price_cents FROM order_items "
            "WHERE order_id = %s ORDER BY id",
            (oid,),
        )
        out.append((oid, cur.fetchall()))
    return out


def vanilla_n1(user_id: int) -> list[Any]:
    with psycopg.connect(dsn(VANILLA_PORT), autocommit=True) as conn:
        with conn.cursor() as cur:
            return n1_loop(cur, user_id)


def rowtrap_backend_prepared_names(cur: Any) -> list[str]:
    cur.execute(
        "SELECT name FROM pg_prepared_statements WHERE name LIKE '\\_\\_rowtrap%%' ORDER BY name"
    )
    return [r[0] for r in cur.fetchall()]


# ---------------------------------------------------------------------------
# 18. --pgbouncer-compat: unnamed backend batches, zero __rowtrap_b_* statements
# ---------------------------------------------------------------------------
def test_18_pgbouncer_compat_unnamed_batches() -> str:
    port, mport = 6435, 9435
    murl = f"http://{PG_HOST}:{mport}"
    proc = start_rowtrap(port, mport, "--pgbouncer-compat")
    try:
        results: dict[str, tuple[int, int, int]] = {}
        for label, cursor_factory, user_id in (
            ("simple", psycopg.ClientCursor, 36),
            ("extended", psycopg.Cursor, 37),
        ):
            expected = vanilla_n1(user_id)
            with psycopg.connect(
                dsn(port), autocommit=True, cursor_factory=cursor_factory, prepare_threshold=None
            ) as conn:
                with conn.cursor() as cur:
                    reset_metrics(murl)
                    got = n1_loop(cur, user_id)
                    m = get_metrics(murl)
                    leaked = rowtrap_backend_prepared_names(cur)
            assert got == expected, f"pgbouncer-compat {label} rows diverged from vanilla!"
            assert m["frontend_queries_total"] == 51, f"{label}: expected 51 frontend, got {m}"
            assert m["batch_queries_total"] >= 1, f"{label}: expected batching, got {m}"
            assert m["backend_queries_total"] <= 5, (
                f"{label}: expected 51 -> <= 5 backend queries, got {m['backend_queries_total']}"
            )
            assert leaked == [], f"{label}: named Rowtrap statements leaked on backend: {leaked}"
            results[label] = (m["frontend_queries_total"], m["backend_queries_total"], len(leaked))
    finally:
        stop_rowtrap(proc)

    # Control: the default (named-statement) mode DOES persist __rowtrap_b_* on the backend session,
    # proving the pg_prepared_statements probe is meaningful.
    with psycopg.connect(dsn(ROWTRAP_PORT), autocommit=True, prepare_threshold=None) as conn:
        with conn.cursor() as cur:
            _ = n1_loop(cur, 38)
            control_names = rowtrap_backend_prepared_names(cur)
    assert any(n.startswith("__rowtrap_b_") for n in control_names), (
        f"control: expected named __rowtrap_b_* statements in default mode, got {control_names}"
    )

    s_fe, s_be, s_leak = results["simple"]
    e_fe, e_be, e_leak = results["extended"]
    return (
        f"Simple {s_fe} -> {s_be}, Extended {e_fe} -> {e_be} bit-for-bit | "
        f"__rowtrap_b_* on backend: compat={s_leak + e_leak} vs default-mode control={len(control_names)}"
    )


# ---------------------------------------------------------------------------
# 19. Live fail-open passthrough kill-switch + graceful SIGTERM drain
# ---------------------------------------------------------------------------
def test_19_live_fail_open_passthrough_and_graceful_drain() -> str:
    port, mport = 6436, 9436
    murl = f"http://{PG_HOST}:{mport}"
    proc = start_rowtrap(port, mport, "--drain-timeout-ms", "5000")
    try:
        exp_a, exp_b, exp_c = vanilla_n1(39), vanilla_n1(40), vanilla_n1(41)
        with psycopg.connect(dsn(port), autocommit=True, cursor_factory=psycopg.ClientCursor) as conn:
            with conn.cursor() as cur:
                # Phase A: collapsing active
                reset_metrics(murl)
                got_a = n1_loop(cur, 39)
                m_a = get_metrics(murl)
                assert got_a == exp_a, "phase A rows diverged"
                assert m_a["backend_queries_total"] <= 5 and m_a["batch_queries_total"] >= 1, m_a

                # Phase B: flip the live kill-switch ON; same socket keeps working in passthrough
                code, body = http_call(f"{murl}/control/passthrough?enabled=true", "POST")
                assert code == 200 and body["passthrough"] is True and body["previous"] is False, body
                h_code, h_body = http_call(f"{murl}/healthz")
                r_code, _ = http_call(f"{murl}/readyz")
                assert h_code == 200 and h_body["passthrough"] is True, h_body
                assert r_code == 200
                reset_metrics(murl)
                got_b = n1_loop(cur, 40)
                m_b = get_metrics(murl)
                assert got_b == exp_b, "passthrough rows diverged"
                assert m_b["batch_queries_total"] == 0, f"passthrough must not batch: {m_b}"
                assert m_b["micro_buffer_hits_total"] == 0, f"passthrough must not serve buffer: {m_b}"
                assert m_b["backend_queries_total"] == 51, f"expected 51 -> 51 in passthrough: {m_b}"
                assert m_b["active_connections"] == 1 and m_b["total_connections"] == 1, (
                    f"kill-switch dropped or replaced the client socket: {m_b}"
                )

                # Phase C: flip OFF; collapsing resumes on the very same connection
                code, body = http_call(f"{murl}/control/passthrough?enabled=false", "POST")
                assert code == 200 and body["passthrough"] is False, body
                reset_metrics(murl)
                got_c = n1_loop(cur, 41)
                m_c = get_metrics(murl)
                assert got_c == exp_c, "post-toggle rows diverged"
                assert m_c["backend_queries_total"] <= 5 and m_c["batch_queries_total"] >= 1, m_c

        # Phase D: SIGTERM while a query is in flight -> in-flight completes, /readyz 503, exit 0
        inflight_result: dict[str, Any] = {}

        def run_slow_query() -> None:
            try:
                with psycopg.connect(dsn(port), autocommit=True) as slow:
                    t0 = time.perf_counter()
                    row = slow.execute("SELECT pg_sleep(0.8), 42").fetchone()
                    inflight_result["value"] = row[1] if row else None
                    inflight_result["elapsed"] = time.perf_counter() - t0
            except Exception as exc:  # noqa: BLE001
                inflight_result["error"] = repr(exc)

        import threading

        worker = threading.Thread(target=run_slow_query)
        worker.start()
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            ops = get_metrics(murl)["operations"]
            if ops["inflight_turns"] >= 1:
                break
            time.sleep(0.01)
        t_sig = time.perf_counter()
        proc.send_signal(signal.SIGTERM)
        time.sleep(0.15)
        ready_code, ready_body = http_call(f"{murl}/readyz")
        refused = False
        try:
            psycopg.connect(dsn(port), connect_timeout=2).close()
        except psycopg.OperationalError:
            refused = True
        worker.join(timeout=10)
        exit_code = proc.wait(timeout=10)
        drain_ms = (time.perf_counter() - t_sig) * 1000.0
        stderr_tail = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""

        assert ready_code == 503 and ready_body.get("reason") == "draining", (ready_code, ready_body)
        assert refused, "new connections must be refused once draining starts"
        assert inflight_result.get("value") == 42, f"in-flight query did not complete: {inflight_result}"
        assert exit_code == 0, f"expected clean exit 0 after drain, got {exit_code}: {stderr_tail[-800:]}"
        assert "drain complete" in stderr_tail, f"missing drain-complete log: {stderr_tail[-800:]}"
    finally:
        stop_rowtrap(proc)

    return (
        f"collapse {m_a['backend_queries_total']} -> passthrough 51/51 (batches=0, same socket) -> "
        f"resumed {m_c['backend_queries_total']} | SIGTERM mid-query: result=42 delivered, "
        f"/readyz=503, new conns refused, exit=0 in {drain_ms:.0f}ms"
    )


# ---------------------------------------------------------------------------
# 20. rowtrap ci-gate detects and blocks an N+1 regression
# ---------------------------------------------------------------------------
def test_20_ci_gate_detects_and_blocks_n1_regression() -> str:
    import re
    import xml.etree.ElementTree as ET

    fixtures = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci_gate_fixtures")
    out_dir = "/tmp"
    md, xml_path, html, js = (
        f"{out_dir}/rowtrap_ci.md",
        f"{out_dir}/rowtrap_ci.xml",
        f"{out_dir}/rowtrap_ci.html",
        f"{out_dir}/rowtrap_ci.json",
    )
    env = dict(os.environ)
    env["DATABASE_URL"] = f"postgresql://{PG_USER}@{PG_HOST}:{VANILLA_PORT}/{PG_DB}"
    env.pop("ROWTRAP_LICENSE_KEY", None)

    def action_text() -> str:
        return open(os.path.join(os.path.dirname(fixtures), "..", "action.yml")).read()

    def gate(script: list[str], *flags: str) -> subprocess.CompletedProcess[str]:
        for f in (md, xml_path, html, js):
            if os.path.exists(f):
                os.remove(f)
        return subprocess.run(
            [
                ROWTRAP_BIN,
                "ci-gate",
                "--upstream",
                f"{PG_HOST}:{VANILLA_PORT}",
                "--max-n1-chains",
                "0",
                "--markdown-out",
                md,
                "--junit-out",
                xml_path,
                "--html-out",
                html,
                "--json-out",
                js,
                *flags,
                "--",
                *script,
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    eager = gate([sys.executable, os.path.join(fixtures, "eager_test.py")])
    assert eager.returncode == 0, f"eager test should pass the gate: rc={eager.returncode}\n{eager.stderr[-1500:]}"
    eager_report = json.load(open(js))
    assert eager_report["audit"]["n1_chains_detected"] == 0, eager_report["audit"]

    lazy = gate([sys.executable, os.path.join(fixtures, "lazy_n1_test.py")])
    assert lazy.returncode == 2, f"lazy N+1 must exit 2: rc={lazy.returncode}\n{lazy.stderr[-1500:]}"
    assert "lazy endpoint OK" in lazy.stdout, "the test command itself must have passed"

    root = ET.parse(xml_path).getroot()
    failures = root.findall(".//failure")
    assert failures, "JUnit XML must contain at least one <failure>"
    assert int(root.get("failures", "0")) == len(failures) >= 1

    md_text = open(md).read()
    assert "FROM orders" in md_text and "FROM order_items" in md_text, md_text[:1200]
    assert "order_items.order_id" in md_text, "markdown must name the join key"
    assert "amplification" in md_text

    html_text = open(html).read()
    assert html_text.lstrip().startswith("<!DOCTYPE html>") and html_text.rstrip().endswith("</html>")
    external = re.findall(r"""(?:src|href)\s*=\s*["']?\s*https?://|url\(\s*["']?https?://|@import""", html_text, re.I)
    assert not external, f"HTML must have zero external asset links: {external}"
    assert "http://" not in html_text and "https://" not in html_text
    assert "<script" not in html_text.lower()

    lazy_report = json.load(open(js))
    chain = lazy_report["audit"]["chains"][0]
    assert lazy_report["exit_code"] == 2 and lazy_report["audit"]["n1_chains_detected"] >= 1

    # Parent SQL the parser cannot read: the passive gate still sees the N+1 below it, while the
    # active proxy stays fail-closed (identical rows, zero batches).
    union = gate([sys.executable, os.path.join(fixtures, "union_parent_n1_test.py")])
    assert union.returncode == 2, f"N+1 below a UNION parent must exit 2: rc={union.returncode}\n{union.stderr[-1500:]}"
    union_chains = json.load(open(js))["audit"]["chains"]
    assert [c["join_key"] for c in union_chains] == ["orders.id -> order_items.order_id"], union_chains
    sys.path.insert(0, fixtures)
    from union_parent_n1_test import run as run_union_parent

    reset_metrics()
    assert run_union_parent(dsn(ROWTRAP_PORT)) == run_union_parent(dsn(VANILLA_PORT))
    proxied = get_metrics()
    assert proxied["batch_queries_total"] == 0, f"active proxy must stay fail-closed: {proxied}"

    # 30 ms of work per row between queries is caught with default settings. The old 15 ms gap
    # (still the proxy's default) would have missed it.
    slow_script = [sys.executable, os.path.join(fixtures, "slow_n1_test.py")]
    slow = gate(slow_script)
    assert slow.returncode == 2, f"slow N+1 must exit 2: rc={slow.returncode}\n{slow.stderr[-1500:]}"
    slow_chains = json.load(open(js))["audit"]["chains"]
    assert [c["join_key"] for c in slow_chains] == ["orders.id -> order_items.order_id"], slow_chains
    assert gate(slow_script, "--burst-gap-ms", "15").returncode == 0, "--burst-gap-ms must be honoured"

    # A run that never touches the tap checked nothing: exit 4, unless explicitly allowed.
    no_queries = [sys.executable, "-c", "pass"]
    bypassed = gate(no_queries)
    assert bypassed.returncode == 4, f"0 queries must exit 4: rc={bypassed.returncode}\n{bypassed.stderr[-1500:]}"
    assert "DB_PORT=$ROWTRAP_PORT" in bypassed.stderr and "0 queries intercepted" in open(md).read()
    assert gate(no_queries, "--allow-zero-queries").returncode == 0

    # Unbounded SELECT: on by default at 1,000 rows, off with 0, silent when a LIMIT is present.
    export = [sys.executable, os.path.join(fixtures, "unbounded_select_test.py")]
    unbounded = gate(export)
    assert unbounded.returncode == 2, f"unbounded SELECT must exit 2: rc={unbounded.returncode}\n{unbounded.stderr[-1500:]}"
    found = json.load(open(js))["safety"]["unbounded_selects"]
    assert [(f["max_rows"], f["executions"]) for f in found] == [(1050, 1)] and "FROM users" in found[0]["sql"], found
    for report in (md, xml_path, html):
        assert "1050 rows" in open(report).read(), report
    assert gate(export + ["--limit"]).returncode == 0
    assert gate(export, "--max-unbounded-rows", "0").returncode == 0
    assert gate(export, "--max-unbounded-rows", "1051").returncode == 0

    # Migration locks: opt-in, one finding per dangerous statement, silent on the safe equivalents.
    migration = [sys.executable, os.path.join(fixtures, "migration_test.py")]
    subprocess.run([*migration, "setup"], env=env, check=True)
    unsafe = gate([*migration, "unsafe"], "--block-unsafe-ddl")
    assert unsafe.returncode == 2, f"unsafe DDL must exit 2: rc={unsafe.returncode}\n{unsafe.stderr[-1500:]}"
    locks = json.load(open(js))["safety"]["unsafe_ddl"]
    assert [d["rule"] for d in locks] == [
        "create-index-without-concurrently",
        "foreign-key-without-not-valid",
        "check-without-not-valid",
        "alter-column-type",
        "drop-index-without-concurrently",
    ], locks
    assert locks[0]["sql"] == "CREATE INDEX idx_t_ref ON rowtrap_gate_fixture.t (ref)", locks[0]
    for report in (md, xml_path):
        assert locks[0]["sql"] in open(report).read(), report
    subprocess.run([*migration, "setup"], env=env, check=True)
    assert gate([*migration, "unsafe"]).returncode == 0, "the migration check must be opt-in"
    subprocess.run([*migration, "setup"], env=env, check=True)
    safe = gate([*migration, "safe"], "--block-unsafe-ddl")
    assert safe.returncode == 0, f"safe DDL must pass: rc={safe.returncode}\n{safe.stderr[-1500:]}"
    assert json.load(open(js))["safety"]["ddl_on_new_tables"] == 2 and "2 statement(s) were not counted" in safe.stderr

    # Red team: values inside flagged SQL must not reach any output, whatever the characters.
    secret_script = os.path.join(fixtures, "secrets_in_sql_test.py")
    planted = ["sk_live_51_PLANTED", "alice.private@corp.example", "4111222233334444", "Müller", "日本語", "✅"]
    red = gate([sys.executable, secret_script], "--block-unsafe-ddl", "--max-unbounded-rows", "100")
    assert red.returncode == 2, f"flagged SQL must exit 2: rc={red.returncode}\n{red.stderr[-1500:]}"
    red_report = json.load(open(js))
    assert red_report["audit"]["chains"] and red_report["safety"]["unbounded_selects"] and red_report["safety"]["unsafe_ddl"]
    outputs = {"stdout": red.stdout, "stderr": red.stderr, **{f: open(f).read() for f in (md, xml_path, html, js)}}
    for where, text in outputs.items():
        for value in planted:
            assert value not in text and json.dumps(value)[1:-1] not in text, f"{value!r} leaked into {where}"
    ET.parse(xml_path)
    shown = gate([sys.executable, secret_script], "--block-unsafe-ddl", "--max-unbounded-rows", "100", "--show-sql-literals")
    assert shown.returncode == 2 and all(v in open(md).read() for v in planted), "--show-sql-literals must show values"

    # Test code cannot reset the gate or switch it off through its metrics port.
    switch_off = (
        "import os,urllib.request as u,urllib.error\n"
        "b=os.environ['ROWTRAP_METRICS_URL']\n"
        "def hit(m,p):\n"
        "    try: return u.urlopen(u.Request(b+p,method=m)).status\n"
        "    except urllib.error.HTTPError as e: return e.code\n"
        "print([hit(*x) for x in (('POST','/control/passthrough?enabled=true'),('GET','/metrics/reset'),('POST','/metrics/reset'),('GET','/metrics'))])\n"
    )
    lazy_path = os.path.join(fixtures, "lazy_n1_test.py")
    attack = f"{switch_off}import runpy\ntry: runpy.run_path({lazy_path!r}, run_name='__main__')\nexcept SystemExit: pass\n{switch_off}"
    locked = gate([sys.executable, "-c", attack])
    assert locked.returncode == 2 and locked.stdout.count("[403, 403, 403, 200]") == 2, (locked.returncode, locked.stdout, locked.stderr[-800:])

    # Tests that insist on TLS get it: from the URL, or from their own settings. (More in ci_gate_tls_test.py.)
    tls_env = {**env, "DATABASE_URL": env["DATABASE_URL"] + "?sslmode=require"}
    upstream = ["--upstream", f"{PG_HOST}:{VANILLA_PORT}"]
    tls = subprocess.run([ROWTRAP_BIN, "ci-gate", *upstream, "--", sys.executable, lazy_path], env=tls_env, capture_output=True, text=True, timeout=60)
    assert tls.returncode == 2 and "orders.id -> order_items.order_id" in tls.stderr, tls.stderr[-800:]
    own = "import os,psycopg; c=psycopg.connect(os.environ['DATABASE_URL'], sslmode='require'); assert c.pgconn.ssl_in_use and c.execute('SELECT 1').fetchone() == (1,)"
    hidden = subprocess.run([ROWTRAP_BIN, "ci-gate", *upstream, "--", sys.executable, "-c", own], env=env, capture_output=True, text=True, timeout=60)
    assert hidden.returncode == 0 and "hint" not in hidden.stderr, hidden.stderr[-800:]

    # The action refuses a binary it cannot verify. `curl` and `uname` are stubbed: no network.
    download_step = action_text()
    download_script = textwrap.dedent(download_step[download_step.index("- name: Get rowtrap binary"):].split("run: |\n", 1)[1].split("\n    - name:", 1)[0])

    def run_download(checksum: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            stubs = os.path.join(tmp, "stubs")
            os.makedirs(stubs)
            files = {
                "uname": '#!/bin/sh\n[ "$1" = -s ] && echo Linux || echo x86_64\n',
                "sha256sum": '#!/bin/sh\nexec shasum -a 256 "$@"\n',
                "curl": f"""#!/bin/bash
while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; url="$1"; shift; done
case "$url" in
  *.sha256) {checksum};;
  *) mkdir -p "{tmp}/p" && echo 'echo fake' > "{tmp}/p/rowtrap" && tar -czf "$out" -C "{tmp}/p" rowtrap;;
esac
""",
            }
            for name, body in files.items():
                if name == "sha256sum" and shutil.which("sha256sum"):
                    continue
                path = os.path.join(stubs, name)
                open(path, "w").write(body)
                os.chmod(path, 0o755)
            script, output = os.path.join(tmp, "step.sh"), os.path.join(tmp, "output")
            open(script, "w").write(download_script)
            step = subprocess.run(
                ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", script],
                env={**env, "PATH": f"{stubs}:{env['PATH']}", "RUNNER_TEMP": tmp, "GITHUB_OUTPUT": output, "ROWTRAP_BIN_INPUT": "", "ROWTRAP_VERSION_INPUT": "", "ACTION_PATH": tmp, "ACTION_REPO": "x/y", "ACTION_REF": "v9.9.9"},
                capture_output=True,
                text=True,
                timeout=60,
            )
            step.stderr += open(output).read() if os.path.exists(output) else ""
            return step

    good = run_download('d=$(dirname "$out"); (cd "$d" && shasum -a 256 rowtrap-linux-x86_64.tar.gz) > "$out"')
    assert good.returncode == 0 and "path=" in good.stderr, (good.stdout, good.stderr)
    for label, checksum, message in (
        ("missing", "exit 22", "Could not download the checksum"),
        ("wrong", 'echo "$(printf 0%.0s {1..64})  rowtrap-linux-x86_64.tar.gz" > "$out"', "Checksum mismatch"),
        ("empty", ': > "$out"', "Checksum mismatch"),
    ):
        bad = run_download(checksum)
        assert bad.returncode == 1 and message in bad.stdout and "path=" not in bad.stderr, (label, bad.returncode, bad.stdout, bad.stderr)

    # The GitHub Action must publish its outputs and job summary on a blocked build too. Run its
    # script with the shell flags GitHub uses, `-e` included.
    action = action_text()
    gate_step = action[action.index("- name: Run tests behind the Rowtrap gate"):]
    action_script = textwrap.dedent(gate_step.split("run: |\n", 1)[1])

    def run_action(test_command: str, block_ddl: str = "false") -> tuple[int, dict[str, str], str]:
        with tempfile.TemporaryDirectory() as tmp:
            script, output, summary = (os.path.join(tmp, n) for n in ("step.sh", "output", "summary"))
            open(script, "w").write(action_script)
            step = subprocess.run(
                ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", script],
                env={
                    **env,
                    "ROWTRAP": ROWTRAP_BIN,
                    "ROWTRAP_UPSTREAM": f"{PG_HOST}:{VANILLA_PORT}",
                    "ROWTRAP_TEST_COMMAND": test_command,
                    "ROWTRAP_MAX_CHAINS": "0",
                    "ROWTRAP_MAX_ELIMINATED": "",
                    "ROWTRAP_MAX_AMP": "",
                    "ROWTRAP_MAX_UNBOUNDED": "1000",
                    "ROWTRAP_MAX_LOOPS": "",
                    "ROWTRAP_BASELINE": "",
                    "ROWTRAP_BLOCK_DDL": block_ddl,
                    "ROWTRAP_REQUIRE_LOCK_TIMEOUT_INPUT": "false",
                    "ROWTRAP_FAIL_ON_ALL_EXEMPT_INPUT": "false",
                    "ROWTRAP_BASE_MIGRATE_COMMAND": "",
                    "ROWTRAP_BURST_GAP_MS_INPUT": "",
                    "ROWTRAP_ALLOW_ZERO": "false",
                    "ROWTRAP_LICENSE_KEY": "",
                    "ROWTRAP_REPO_PRIVATE": "false",
                    "REPORT_DIR": os.path.join(tmp, "reports"),
                    "GITHUB_OUTPUT": output,
                    "GITHUB_STEP_SUMMARY": summary,
                },
                capture_output=True,
                text=True,
                timeout=120,
            )
            assert os.path.exists(output), f"action wrote no outputs: rc={step.returncode}\n{step.stderr[-1500:]}"
            outputs = dict(line.split("=", 1) for line in open(output).read().splitlines())
            assert os.path.exists(outputs["json"]) and os.path.exists(outputs["html"]), outputs
            return step.returncode, outputs, open(summary).read()

    for fixture, want in (("lazy_n1_test.py", 2), ("eager_test.py", 0)):
        rc, outputs, summary = run_action(f"{sys.executable} {os.path.join(fixtures, fixture)}")
        assert (rc, outputs["exit-code"]) == (want, str(want)), (fixture, rc, outputs)
        assert "Rowtrap Gate" in summary, "the job summary must carry the report"
    subprocess.run([*migration, "setup"], env=env, check=True)
    for command, ddl, text in (
        (" ".join(export), "false", "Unbounded SELECTs"),
        (" ".join([*migration, "unsafe"]), "true", "Dangerous migration locks"),
    ):
        rc, outputs, summary = run_action(command, ddl)
        assert (rc, outputs["exit-code"]) == (2, "2") and text in summary, (command, rc, outputs)
    rc, outputs, _ = run_action("true")
    assert (rc, outputs["exit-code"]) == (4, "4"), (rc, outputs)

    # A failing test command's own exit code is preserved (distinct from policy exit 2).
    failing = gate([sys.executable, "-c", "import sys; sys.exit(1)"])
    assert failing.returncode == 1, f"test failure exit code must be preserved, got {failing.returncode}"

    return (
        f"eager -> exit 0 (0 chains) | lazy N+1 -> exit 2 ({chain['observed_child_queries']} child queries, "
        f"{chain['amplification']:.1f}x amplification, {len(failures)} JUnit failure(s)) | "
        f"UNION parent -> exit 2, proxy batches=0 | 30 ms/row -> exit 2 | 0 queries -> exit 4 | unbounded SELECT -> exit 2 | unsafe DDL -> exit 2 (5 rules), safe DDL -> exit 0 | planted secrets: 0 leaks in 6 outputs | control port locked | bad checksum refused | action outputs on failure OK | failing tests -> exit 1 | HTML {len(html_text) // 1024} KiB, 0 external refs"
    )


ALL_TESTS: list[tuple[str, Callable[[], str]]] = [
    ("test_01_cold_n_plus_1_simple_query", test_01_cold_n_plus_1_simple_query),
    ("test_02_cold_n_plus_1_extended_prepared", test_02_cold_n_plus_1_extended_prepared),
    ("test_03_nested_multi_hop_waterfall", test_03_nested_multi_hop_waterfall),
    ("test_04_limit_order_by_per_key", test_04_limit_order_by_per_key),
    ("test_05_empty_keys_and_nulls", test_05_empty_keys_and_nulls),
    ("test_06_duplicate_parent_keys", test_06_duplicate_parent_keys),
    ("test_07_early_loop_break_slow_start", test_07_early_loop_break_slow_start),
    ("test_08_mid_loop_mvcc_write_invalidation", test_08_mid_loop_mvcc_write_invalidation),
    ("test_09_fail_closed_volatile_and_for_update", test_09_fail_closed_volatile_and_for_update),
    ("test_10_index_plan_preservation", test_10_index_plan_preservation),
    ("test_11_burst_gap_and_tx_only_isolation", test_11_burst_gap_and_tx_only_isolation),
    ("test_12_end_to_end_tls_collapse", test_12_end_to_end_tls_collapse),
    ("test_13_rls_set_config_tenant_isolation", test_13_rls_set_config_tenant_isolation),
    ("test_14_discard_and_deallocate_plan_recovery", test_14_discard_and_deallocate_plan_recovery),
    ("test_15_ssthresh_promotion_and_multiplicative_demotion", test_15_ssthresh_promotion_and_multiplicative_demotion),
    ("test_16_live_alter_table_0a000_and_open_tx_safety", test_16_live_alter_table_0a000_and_open_tx_safety),
    ("test_17_copy_stream_and_listen_notify_passthrough", test_17_copy_stream_and_listen_notify_passthrough),
    ("test_18_pgbouncer_compat_unnamed_batches", test_18_pgbouncer_compat_unnamed_batches),
    ("test_19_live_fail_open_passthrough_and_graceful_drain", test_19_live_fail_open_passthrough_and_graceful_drain),
    ("test_20_ci_gate_detects_and_blocks_n1_regression", test_20_ci_gate_detects_and_blocks_n1_regression),
]


def selected_tests() -> list[tuple[str, Callable[[], str]]]:
    only = os.environ.get("ROWTRAP_TESTS", "").strip()
    if not only:
        return ALL_TESTS
    wanted = {int(x) for x in only.split(",") if x.strip()}
    return [t for i, t in enumerate(ALL_TESTS, start=1) if i in wanted]


def main() -> int:
    tests = selected_tests()
    total = len(tests)
    print("================================================================================")
    print(f" Rowtrap {total}-CASE ADVERSARIAL DIFFERENTIAL EQUIVALENCE SUITE")
    print(f" Vanilla PostgreSQL -> {PG_HOST}:{VANILLA_PORT} (TLS :{TLS_PG_PORT}) | Rowtrap -> {PG_HOST}:{ROWTRAP_PORT}")
    print("================================================================================")
    passed = 0
    failed = 0
    for idx, (name, fn) in enumerate(tests, start=1):
        try:
            detail = fn()
            print(f"[{idx:02d}/{total:02d}] PASS {name}\n        -> {detail}")
            passed += 1
        except Exception as exc:
            print(f"[{idx:02d}/{total:02d}] FAIL {name}\n        -> {type(exc).__name__}: {exc}")
            failed += 1

    print("================================================================================")
    print(f" RESULT: {passed}/{total} PASSED, {failed}/{total} FAILED")
    print("================================================================================")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
