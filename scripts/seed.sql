-- Rowtrap benchmark & playground dataset (shared by scripts/setup_pg.sh and docker-compose.yml).
-- 10,000 users | 5,000 products | 50,000 orders | 250,000 order_items | 200,000 shipping_events
SET synchronous_commit = off;
SET client_min_messages = warning;

DO $$
BEGIN
    CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
EXCEPTION WHEN OTHERS THEN
    NULL;
END $$;

CREATE TABLE users (
    id BIGINT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    tier TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE products (
    id BIGINT PRIMARY KEY,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    unit_price_cents INTEGER NOT NULL
);

CREATE TABLE orders (
    id BIGINT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    referrer_user_id BIGINT NULL,
    status TEXT NOT NULL,
    total_cents INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE order_items (
    id BIGSERIAL PRIMARY KEY,
    order_id BIGINT NOT NULL,
    product_id BIGINT NOT NULL,
    qty INTEGER NOT NULL,
    price_cents INTEGER NOT NULL
);

CREATE TABLE shipping_events (
    id BIGSERIAL PRIMARY KEY,
    order_id BIGINT NOT NULL,
    event_type TEXT NOT NULL,
    location TEXT NOT NULL,
    seq_no INTEGER NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL
);

INSERT INTO users (id, email, full_name, tier, created_at)
SELECT
    g,
    'user_' || g || '@rowtrap-bench.internal',
    'Customer ' || g,
    CASE (g % 3) WHEN 0 THEN 'enterprise' WHEN 1 THEN 'pro' ELSE 'standard' END,
    TIMESTAMPTZ '2026-01-01 00:00:00+00' + (g || ' minutes')::interval
FROM generate_series(1, 10000) AS g;

INSERT INTO products (id, sku, name, category, unit_price_cents)
SELECT
    g,
    'SKU-' || lpad(g::text, 6, '0'),
    'Product ' || g,
    CASE (g % 5)
        WHEN 0 THEN 'hardware'
        WHEN 1 THEN 'networking'
        WHEN 2 THEN 'storage'
        WHEN 3 THEN 'compute'
        ELSE 'accessories'
    END,
    500 + ((g * 137) % 49500)
FROM generate_series(1, 5000) AS g;

INSERT INTO orders (id, user_id, referrer_user_id, status, total_cents, created_at)
SELECT
    g,
    CASE
        WHEN g <= 35000 THEN ((g - 1) / 50) + 1
        ELSE 701 + ((g - 35001) % 9300)
    END,
    CASE
        WHEN g BETWEEN 49966 AND 49970 THEN NULL
        WHEN (g % 11) = 0 THEN NULL
        ELSE ((g * 7) % 10000) + 1
    END,
    CASE (g % 4)
        WHEN 0 THEN 'delivered'
        WHEN 1 THEN 'shipped'
        WHEN 2 THEN 'processing'
        ELSE 'paid'
    END,
    1000 + ((g * 997) % 250000),
    TIMESTAMPTZ '2026-06-01 00:00:00+00' + (g || ' seconds')::interval
FROM generate_series(1, 50000) AS g;

INSERT INTO order_items (order_id, product_id, qty, price_cents)
SELECT
    o_id,
    ((o_id * 31 + item_no * 17) % 5000) + 1,
    1 + ((o_id + item_no) % 4),
    500 + (((o_id * 73 + item_no * 919)) % 49500)
FROM generate_series(1, 49950) AS o_id
CROSS JOIN generate_series(1, 5) AS item_no;

INSERT INTO order_items (order_id, product_id, qty, price_cents)
SELECT
    o_id,
    ((o_id * 31 + item_no * 17) % 5000) + 1,
    1 + ((o_id + item_no) % 4),
    500 + (((o_id * 73 + item_no * 919)) % 49500)
FROM generate_series(49966, 50000) AS o_id
CROSS JOIN generate_series(1, 7) AS item_no;

INSERT INTO order_items (order_id, product_id, qty, price_cents)
SELECT
    50000,
    (item_no * 113) % 5000 + 1,
    2,
    1999 + item_no * 100
FROM generate_series(1, 5) AS item_no;

INSERT INTO shipping_events (order_id, event_type, location, seq_no, occurred_at)
SELECT
    o_id,
    CASE s
        WHEN 1 THEN 'order_packed'
        WHEN 2 THEN 'departed_facility'
        WHEN 3 THEN 'in_transit_hub'
        ELSE 'out_for_delivery'
    END,
    'Facility-' || ((o_id + s) % 50),
    s,
    TIMESTAMPTZ '2026-06-02 00:00:00+00' + ((o_id + s * 3600) || ' seconds')::interval
FROM generate_series(1, 50000) AS o_id
CROSS JOIN generate_series(1, 4) AS s;

ALTER TABLE orders ADD CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users(id);
ALTER TABLE orders ADD CONSTRAINT fk_orders_referrer FOREIGN KEY (referrer_user_id) REFERENCES users(id);
ALTER TABLE order_items ADD CONSTRAINT fk_order_items_order FOREIGN KEY (order_id) REFERENCES orders(id);
ALTER TABLE order_items ADD CONSTRAINT fk_order_items_product FOREIGN KEY (product_id) REFERENCES products(id);
ALTER TABLE shipping_events ADD CONSTRAINT fk_shipping_events_order FOREIGN KEY (order_id) REFERENCES orders(id);

CREATE INDEX idx_orders_user_id ON orders(user_id);
CREATE INDEX idx_orders_referrer_user_id ON orders(referrer_user_id);
CREATE INDEX idx_order_items_order_id ON order_items(order_id);
CREATE INDEX idx_order_items_product_id ON order_items(product_id);
CREATE INDEX idx_shipping_events_order_id ON shipping_events(order_id);

VACUUM ANALYZE;
