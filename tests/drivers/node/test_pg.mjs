import assert from "node:assert/strict";
import pg from "pg";

const { Client } = pg;

const PGHOST = process.env.PGHOST || "127.0.0.1";
const VANILLA_PORT = Number(process.env.VANILLA_PORT || "5432");
const ROWTRAP_PORT = Number(process.env.ROWTRAP_PORT || "6432");
const PGUSER = process.env.PGUSER || "postgres";
const PGPASSWORD = process.env.PGPASSWORD || undefined;
const PGDATABASE = process.env.PGDATABASE || "rowtrap";
const METRICS_URL = process.env.ROWTRAP_METRICS_URL || "http://127.0.0.1:9432";

async function resetMetrics() {
  const res = await fetch(`${METRICS_URL}/metrics/reset`, { method: "POST" });
  assert.equal(res.status, 200);
}

async function getMetrics() {
  const res = await fetch(`${METRICS_URL}/metrics`);
  assert.equal(res.status, 200);
  return await res.json();
}

async function runNodeWorkload(port, shouldReset) {
  const client = new Client({
    host: PGHOST,
    port,
    user: PGUSER,
    password: PGPASSWORD,
    database: PGDATABASE,
  });
  await client.connect();
  try {
    if (shouldReset) {
      await resetMetrics();
    }

    // 1. Cold 50-order parameterized $1 N+1 loop (both unnamed & named prepared statements)
    const ordersRes = await client.query(
      "SELECT id, status, total_cents FROM orders WHERE user_id = $1 ORDER BY id LIMIT 50",
      [52]
    );
    assert.equal(ordersRes.rows.length, 50);

    const nPlusOne = [];
    for (const ord of ordersRes.rows) {
      const itemsRes = await client.query(
        "SELECT id, order_id, product_id, qty, price_cents FROM order_items WHERE order_id = $1 ORDER BY id",
        [ord.id]
      );
      nPlusOne.push({ order: ord, items: itemsRes.rows });
    }

    // 2. Per-key ORDER BY + LIMIT 2 (using named prepared statement in node-postgres!)
    const top2PerOrder = [];
    for (const ord of ordersRes.rows) {
      const top2Res = await client.query({
        name: "node_pg_top2_items",
        text: "SELECT id, order_id, price_cents FROM order_items WHERE order_id = $1 ORDER BY price_cents DESC, id ASC LIMIT 2",
        values: [ord.id],
      });
      assert.equal(top2Res.rows.length, 2);
      top2PerOrder.push({ order_id: ord.id, top2: top2Res.rows });
    }

    // 3. Empty keys (15 zero-item orders in 49951..50000)
    const edgeOrders = await client.query(
      "SELECT id FROM orders WHERE id BETWEEN 49951 AND 50000 ORDER BY id"
    );
    assert.equal(edgeOrders.rows.length, 50);
    const emptyTest = [];
    let zeroCount = 0;
    for (const ord of edgeOrders.rows) {
      const itemsRes = await client.query(
        "SELECT id, qty, price_cents FROM order_items WHERE order_id = $1 ORDER BY id",
        [ord.id]
      );
      if (itemsRes.rows.length === 0) zeroCount += 1;
      emptyTest.push({ order_id: ord.id, items: itemsRes.rows });
    }
    assert.equal(zeroCount, 15);

    return { nPlusOne, top2PerOrder, emptyTest };
  } finally {
    await client.end();
  }
}

const vanilla = await runNodeWorkload(VANILLA_PORT, false);
const rowtrap = await runNodeWorkload(ROWTRAP_PORT, true);
const m = await getMetrics();

assert.deepStrictEqual(rowtrap, vanilla, "node-postgres output diverged between Vanilla and Rowtrap!");
assert.equal(m.frontend_queries_total, 152, `expected 152 frontend queries, got ${m.frontend_queries_total}`);
assert.ok(
  m.backend_queries_total <= 18,
  `expected backend_queries_total <= 18, got ${m.backend_queries_total}`
);
assert.ok(
  m.negative_cache_hits_total >= 14,
  `expected negative_cache_hits_total >= 14, got ${m.negative_cache_hits_total}`
);

console.log(
  `[PASS] Node.js (${process.version}) node-postgres (pg) | 100.0% bit-for-bit match | ` +
    `queries collapsed ${m.frontend_queries_total} -> ${m.backend_queries_total} ` +
    `(${m.query_reduction_pct.toFixed(1)}% reduction, negative_hits=${m.negative_cache_hits_total})`
);
