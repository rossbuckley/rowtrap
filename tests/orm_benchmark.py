#!/usr/bin/env python3
"""
Rowtrap Empirical SQLAlchemy ORM Benchmark Suite.
Executes an unmodified request-scoped SQLAlchemy 2.0 ORM endpoint fetching 50 orders for a cold user
and lazily traversing:
  - order.items
  - item.product
  - top-3 order.shipping_events (ORDER BY seq_no DESC, id DESC LIMIT 3)
Compares Vanilla PostgreSQL vs Rowtrap across 20 cold distinct users, asserting 100.0% identical
serialized JSON payloads, measuring p50/p95/p99 latency speedup, and reporting exact backend query collapse.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import statistics
import sys
import time
import urllib.request
from typing import Any

from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String, bindparam, create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

PG_HOST = os.environ.get("PGHOST", "127.0.0.1")
PG_USER = os.environ.get("PGUSER", "postgres")
PG_PASS = os.environ.get("PGPASSWORD")
PG_DB = os.environ.get("PGDATABASE", "rowtrap")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    email: Mapped[str] = mapped_column(String)
    full_name: Mapped[str] = mapped_column(String)
    tier: Mapped[str] = mapped_column(String)


class Product(Base):
    __tablename__ = "products"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sku: Mapped[str] = mapped_column(String)
    name: Mapped[str] = mapped_column(String)
    category: Mapped[str] = mapped_column(String)
    unit_price_cents: Mapped[int] = mapped_column(Integer)


class ShippingEvent(Base):
    __tablename__ = "shipping_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    order_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("orders.id"))
    event_type: Mapped[str] = mapped_column(String)
    location: Mapped[str] = mapped_column(String)
    seq_no: Mapped[int] = mapped_column(Integer)
    occurred_at: Mapped[Any] = mapped_column(DateTime(timezone=True))


class OrderItem(Base):
    __tablename__ = "order_items"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    order_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("orders.id"))
    product_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("products.id"))
    qty: Mapped[int] = mapped_column(Integer)
    price_cents: Mapped[int] = mapped_column(Integer)
    product: Mapped[Product] = relationship("Product", lazy="select")


class Order(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    user_id: Mapped[int] = mapped_column(BigInteger, ForeignKey("users.id"))
    status: Mapped[str] = mapped_column(String)
    total_cents: Mapped[int] = mapped_column(Integer)
    items: Mapped[list[OrderItem]] = relationship(
        "OrderItem",
        lazy="select",
        order_by="OrderItem.id",
    )


def sa_url(port: int) -> str:
    auth = f"{PG_USER}:{PG_PASS}" if PG_PASS else PG_USER
    return f"postgresql+psycopg://{auth}@{PG_HOST}:{port}/{PG_DB}"


def fetch_json(url: str, method: str = "GET") -> dict[str, Any]:
    req = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


TOP3_SHIPPING_STMT = (
    select(ShippingEvent)
    .where(ShippingEvent.order_id == bindparam("oid"))
    .order_by(ShippingEvent.seq_no.desc(), ShippingEvent.id.desc())
    .limit(3)
)


def render_user_orders_endpoint(session: Session, user_id: int) -> str:
    """
    Unmodified SQLAlchemy ORM endpoint handler (fires ~350 sequential SQL queries per cold user):
      1. Fetch 50 orders for `user_id`
      2. Lazily iterate `order.items` (50 queries)
      3. Lazily dereference `item.product` (~250 queries)
      4. Fetch top-3 `shipping_events` per order via `LIMIT 3` (50 queries)
    Returns canonical serialized JSON string.
    """
    orders = (
        session.scalars(
            select(Order).where(Order.user_id == user_id).order_by(Order.id).limit(50)
        )
        .all()
    )
    payload_orders = []
    for order in orders:
        items_json = []
        for item in order.items:
            prod = item.product
            items_json.append(
                {
                    "id": item.id,
                    "qty": item.qty,
                    "price_cents": item.price_cents,
                    "product": {
                        "id": prod.id,
                        "sku": prod.sku,
                        "name": prod.name,
                        "category": prod.category,
                        "unit_price_cents": prod.unit_price_cents,
                    },
                }
            )
        events = session.scalars(TOP3_SHIPPING_STMT, {"oid": order.id}).all()
        events_json = [
            {
                "id": ev.id,
                "seq_no": ev.seq_no,
                "event_type": ev.event_type,
                "location": ev.location,
                "occurred_at": ev.occurred_at.isoformat(),
            }
            for ev in events
        ]
        payload_orders.append(
            {
                "order_id": order.id,
                "status": order.status,
                "total_cents": order.total_cents,
                "items": items_json,
                "shipping_events": events_json,
            }
        )
    return json.dumps({"user_id": user_id, "orders": payload_orders}, sort_keys=True)


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def run_suite(engine: Engine, user_ids: list[int], warmup_user_id: int = 100) -> tuple[list[str], list[float]]:
    responses: list[str] = []
    latencies_ms: list[float] = []
    with engine.connect() as conn:
        # Warm connection & SQLAlchemy ORM mappers on a disjoint user, then issue a SET barrier
        with Session(bind=conn) as warm_session:
            _ = render_user_orders_endpoint(warm_session, warmup_user_id)
        conn.exec_driver_sql("SET application_name = 'rowtrap_orm_bench'")
        gc.collect()
        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            for uid in user_ids:
                t0 = time.perf_counter()
                with Session(bind=conn) as session:
                    body = render_user_orders_endpoint(session, uid)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                responses.append(body)
                latencies_ms.append(elapsed_ms)
        finally:
            if gc_was_enabled:
                gc.enable()
            gc.collect()
    return responses, latencies_ms


def run_compare_mode(args: argparse.Namespace) -> int:
    user_ids = list(range(args.start_user, args.start_user + args.num_users))
    vanilla_engine = create_engine(sa_url(args.vanilla_port), isolation_level="AUTOCOMMIT")
    rowtrap_engine = create_engine(sa_url(args.rowtrap_port), isolation_level="AUTOCOMMIT")

    try:
        v_resps, v_lats = run_suite(vanilla_engine, user_ids, warmup_user_id=100)

        # Warm Rowtrap connection on disjoint user_id=100, flush MicroBuffer immediately via SET barrier,
        # and reset Rowtrap telemetry before timing the 20 cold distinct users.
        with rowtrap_engine.connect() as conn:
            with Session(bind=conn) as warm_session:
                _ = render_user_orders_endpoint(warm_session, 100)
            conn.exec_driver_sql("SET application_name = 'rowtrap_orm_bench'")
            fetch_json(f"{args.metrics_url}/metrics/reset", method="POST")
            s_resps: list[str] = []
            s_lats: list[float] = []
            gc.collect()
            gc_was_enabled = gc.isenabled()
            gc.disable()
            try:
                for uid in user_ids:
                    t0 = time.perf_counter()
                    with Session(bind=conn) as session:
                        body = render_user_orders_endpoint(session, uid)
                    s_lats.append((time.perf_counter() - t0) * 1000.0)
                    s_resps.append(body)
            finally:
                if gc_was_enabled:
                    gc.enable()
                gc.collect()

        metrics = fetch_json(f"{args.metrics_url}/metrics")
    finally:
        vanilla_engine.dispose()
        rowtrap_engine.dispose()

    # Strict 100.0% JSON equivalence check across all 20 cold users
    for idx, uid in enumerate(user_ids):
        if v_resps[idx] != s_resps[idx]:
            print(f"FATAL: JSON mismatch on cold user_id={uid}!", file=sys.stderr)
            return 1

    v_sorted = sorted(v_lats)
    s_sorted = sorted(s_lats)
    v_p50, v_p95, v_p99 = percentile(v_sorted, 50), percentile(v_sorted, 95), percentile(v_sorted, 99)
    s_p50, s_p95, s_p99 = percentile(s_sorted, 50), percentile(s_sorted, 95), percentile(s_sorted, 99)
    v_mean = statistics.mean(v_lats)
    s_mean = statistics.mean(s_lats)

    fe_total = metrics["frontend_queries_total"]
    be_total = metrics["backend_queries_total"]
    fe_per_req = fe_total / len(user_ids)
    be_per_req = be_total / len(user_ids)
    reduction_pct = metrics["query_reduction_pct"]
    collapse_ratio = metrics["collapse_ratio"]
    speedup_p50 = v_p50 / max(s_p50, 0.001)
    speedup_p99 = v_p99 / max(s_p99, 0.001)
    speedup_mean = v_mean / max(s_mean, 0.001)

    print("--------------------------------------------------------------------------------")
    print(f" {args.label}")
    print("--------------------------------------------------------------------------------")
    print(f" Cold Distinct Users Tested : {len(user_ids)} (user_ids {user_ids[0]}..{user_ids[-1]})")
    print(" JSON Payload Equivalence   : 100.0% IDENTICAL (20/20 byte-for-byte JSON match)")
    print(
        f" Queries / Endpoint Request : {fe_per_req:.1f} -> {be_per_req:.1f} "
        f"({collapse_ratio:.2f}x collapse | {reduction_pct:.1f}% reduction)"
    )
    print(
        f" Total Queries (20 Requests): {fe_total} frontend -> {be_total} backend "
        f"({metrics['micro_buffer_hits_total']} zero-RTT micro-buffer hits)"
    )
    print(
        f" Vanilla Latency (ms)       : mean={v_mean:7.2f} | p50={v_p50:7.2f} | p95={v_p95:7.2f} | p99={v_p99:7.2f}"
    )
    print(
        f" Rowtrap  Latency (ms)       : mean={s_mean:7.2f} | p50={s_p50:7.2f} | p95={s_p95:7.2f} | p99={s_p99:7.2f}"
    )
    print(
        f" Endpoint Speedup           : mean={speedup_mean:6.2f}x | p50={speedup_p50:6.2f}x | p99={speedup_p99:6.2f}x"
    )
    if "stage_timings_us" in metrics:
        st = metrics["stage_timings_us"]
        n = max(len(user_ids), 1)
        print(
            f" Rowtrap Hot-Path (us/req)   : "
            f"decode={st['frontend_decode_us']/n:.0f} | "
            f"ast={st['ast_analyze_us']/n:.0f} | "
            f"buf={st['buffer_lookup_us']/n:.0f} | "
            f"lineage={st['lineage_ingest_us']/n:.0f} | "
            f"pg_io={st['upstream_exec_us']/n:.0f} | "
            f"write={st['frontend_write_us']/n:.0f}"
        )
    print("--------------------------------------------------------------------------------")

    if args.min_reduction_pct > 0 and reduction_pct < args.min_reduction_pct:
        print(
            f"FAIL: query reduction {reduction_pct:.1f}% < required {args.min_reduction_pct:.1f}%",
            file=sys.stderr,
        )
        return 1
    if args.min_p50_speedup > 0 and speedup_p50 < args.min_p50_speedup:
        print(
            f"FAIL: p50 speedup {speedup_p50:.2f}x < required {args.min_p50_speedup:.2f}x",
            file=sys.stderr,
        )
        return 1
    if args.min_p99_speedup > 0 and speedup_p99 < args.min_p99_speedup:
        print(
            f"FAIL: p99 speedup {speedup_p99:.2f}x < required {args.min_p99_speedup:.2f}x",
            file=sys.stderr,
        )
        return 1
    return 0


def run_audit_traffic_mode(args: argparse.Namespace) -> int:
    user_ids = list(range(args.start_user, args.start_user + args.num_users))
    audit_engine = create_engine(sa_url(args.rowtrap_port), isolation_level="AUTOCOMMIT")
    try:
        with audit_engine.connect() as conn:
            conn.exec_driver_sql("SELECT 1")
            fetch_json(f"{args.metrics_url}/metrics/reset", method="POST")
            for uid in user_ids:
                with Session(bind=conn) as session:
                    _ = render_user_orders_endpoint(session, uid)
    finally:
        audit_engine.dispose()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    cmp_p = sub.add_parser("compare")
    cmp_p.add_argument("--label", required=True)
    cmp_p.add_argument("--vanilla-port", type=int, required=True)
    cmp_p.add_argument("--rowtrap-port", type=int, required=True)
    cmp_p.add_argument("--metrics-url", default="http://127.0.0.1:9432")
    cmp_p.add_argument("--start-user", type=int, default=1)
    cmp_p.add_argument("--num-users", type=int, default=20)
    cmp_p.add_argument("--min-reduction-pct", type=float, default=85.0)
    cmp_p.add_argument("--min-p50-speedup", type=float, default=0.0)
    cmp_p.add_argument("--min-p99-speedup", type=float, default=0.0)

    aud_p = sub.add_parser("audit-traffic")
    aud_p.add_argument("--rowtrap-port", type=int, required=True)
    aud_p.add_argument("--metrics-url", default="http://127.0.0.1:9432")
    aud_p.add_argument("--start-user", type=int, default=61)
    aud_p.add_argument("--num-users", type=int, default=10)

    args = parser.parse_args()
    if args.cmd == "compare":
        return run_compare_mode(args)
    return run_audit_traffic_mode(args)


if __name__ == "__main__":
    sys.exit(main())
