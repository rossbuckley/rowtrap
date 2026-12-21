#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
STRIDE_PORT="${STRIDE_PORT:-6432}"
METRICS_PORT="${METRICS_PORT:-9432}"

if ! psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER:-postgres}" -d "${PGDATABASE:-stride}" -Atc "SELECT count(*) FROM order_items" 2>/dev/null | grep -q "^250000$"; then
    ./scripts/setup_pg.sh
fi

if [ ! -x "${ROOT_DIR}/target/release/stride" ]; then
    RUSTFLAGS="-D warnings" cargo build --release
fi

STRIDE_PID=""
cleanup() {
    if [ -n "${STRIDE_PID}" ] && kill -0 "${STRIDE_PID}" 2>/dev/null; then
        kill "${STRIDE_PID}" 2>/dev/null || true
        wait "${STRIDE_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

pkill -f "target/release/stride" 2>/dev/null || true
sleep 0.2

./target/release/stride proxy \
    --listen "${PGHOST}:${STRIDE_PORT}" \
    --upstream "${PGHOST}:${PGPORT}" \
    --isolation burst \
    --burst-gap-ms 15 \
    --metrics-listen "${PGHOST}:${METRICS_PORT}" >/tmp/stride_drivers.log 2>&1 &
STRIDE_PID=$!

for _ in $(seq 1 40); do
    if curl -fsS "http://${PGHOST}:${METRICS_PORT}/metrics" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

echo "================================================================================"
echo " STRIDE MULTI-DRIVER WIRE-PROTOCOL EQUIVALENCE MATRIX"
echo " Vanilla PostgreSQL -> ${PGHOST}:${PGPORT} | STRIDE Proxy -> ${PGHOST}:${STRIDE_PORT}"
echo "================================================================================"

export PGHOST
export VANILLA_PORT="${PGPORT}"
export STRIDE_PORT
export STRIDE_METRICS_URL="http://${PGHOST}:${METRICS_PORT}"

# 1. Python psycopg v3 (Text & Binary wire format=1)
PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [ ! -x "${PYTHON_BIN}" ]; then
    echo "[FAIL] Python driver suite cannot run: ${PYTHON_BIN} not found." >&2
    echo "       Create it first: python3 -m venv .venv && .venv/bin/pip install 'psycopg[binary]' sqlalchemy" >&2
    exit 1
fi
if ! "${PYTHON_BIN}" -c "import psycopg" >/dev/null 2>&1; then
    echo "[FAIL] Python driver suite cannot run: psycopg is not installed in ${ROOT_DIR}/.venv." >&2
    echo "       Install it: .venv/bin/pip install 'psycopg[binary]' sqlalchemy" >&2
    exit 1
fi
"${PYTHON_BIN}" "${ROOT_DIR}/tests/drivers/python_driver.py"

# 2. Node.js node-postgres (`pg`)
if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
    if [ ! -d "${ROOT_DIR}/tests/drivers/node/node_modules/pg" ]; then
        (cd "${ROOT_DIR}/tests/drivers/node" && npm install --no-audit --no-fund --silent)
    fi
    node "${ROOT_DIR}/tests/drivers/node/test_pg.mjs"
fi

# 3. Go `github.com/jackc/pgx/v5` (Prepared & Unprepared Binary wire format=1)
if command -v go >/dev/null 2>&1; then
    (
        cd "${ROOT_DIR}/tests/drivers/go"
        if [ ! -f "go.sum" ]; then
            go mod tidy
        fi
        go run .
    )
fi

echo "================================================================================"
echo " ALL AVAILABLE LANGUAGE DRIVERS PASSED BIT-FOR-BIT WITH VERIFIED QUERY COLLAPSE"
echo "================================================================================"
