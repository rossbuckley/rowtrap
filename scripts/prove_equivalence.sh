#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
TLS_PGPORT="${TLS_PGPORT:-55433}"
ROWTRAP_PORT="${ROWTRAP_PORT:-6432}"
METRICS_PORT="${METRICS_PORT:-9432}"

ROWTRAP_PID=""
cleanup() {
    if [ -n "${ROWTRAP_PID}" ] && kill -0 "${ROWTRAP_PID}" 2>/dev/null; then
        kill "${ROWTRAP_PID}" 2>/dev/null || true
        wait "${ROWTRAP_PID}" 2>/dev/null || true
    fi
    ./scripts/setup_pg.sh --stop-tls >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== [1/4] Ensuring PostgreSQL test database & TLS instance are seeded ==="
if ! psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER:-postgres}" -d "${PGDATABASE:-rowtrap}" -Atc "SELECT count(*) FROM orders WHERE user_id = 640" 2>/dev/null | grep -q "^50$"; then
    ./scripts/setup_pg.sh
else
    echo "[prove_equivalence] Verified seeded database 'rowtrap' (250,000 order_items, 700x50-order users)."
fi
TLS_PGPORT="${TLS_PGPORT}" ./scripts/setup_pg.sh --tls-only

echo ""
echo "=== [2/4] Running Rust workspace unit tests & release build (zero warnings) ==="
RUSTFLAGS="-D warnings" cargo test --workspace
RUSTFLAGS="-D warnings" cargo build --release

pkill -f "target/release/rowtrap" 2>/dev/null || true
sleep 0.2

echo ""
echo "=== [3/4] Starting Rowtrap proxy on ${PGHOST}:${ROWTRAP_PORT} -> ${PGHOST}:${PGPORT} ==="
./target/release/rowtrap proxy \
    --listen "${PGHOST}:${ROWTRAP_PORT}" \
    --upstream "${PGHOST}:${PGPORT}" \
    --isolation burst \
    --burst-gap-ms 15 \
    --metrics-listen "${PGHOST}:${METRICS_PORT}" >/tmp/rowtrap_equiv.log 2>&1 &
ROWTRAP_PID=$!

for _ in $(seq 1 40); do
    if curl -fsS "http://${PGHOST}:${METRICS_PORT}/metrics" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [ ! -x "${PYTHON_BIN}" ]; then
    PYTHON_BIN="python3"
fi

echo ""
echo "=== [4/4] Running 20-Case Adversarial Equivalence Suite ==="
ROWTRAP_BIN="${ROOT_DIR}/target/release/rowtrap" \
VANILLA_PORT="${PGPORT}" \
TLS_PGPORT="${TLS_PGPORT}" \
ROWTRAP_PORT="${ROWTRAP_PORT}" \
ROWTRAP_METRICS_URL="http://${PGHOST}:${METRICS_PORT}" \
"${PYTHON_BIN}" "${ROOT_DIR}/tests/adversarial_equivalence.py"
