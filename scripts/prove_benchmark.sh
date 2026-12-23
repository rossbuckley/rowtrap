#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
ROWTRAP_PORT="${ROWTRAP_PORT:-6432}"
VANILLA_RTT_PORT="${VANILLA_RTT_PORT:-6431}"
METRICS_PORT="${METRICS_PORT:-9432}"
VANILLA_RTT_METRICS_PORT="${VANILLA_RTT_METRICS_PORT:-9431}"

if ! psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER:-postgres}" -d "${PGDATABASE:-rowtrap}" -Atc "SELECT count(*) FROM orders WHERE user_id = 640" 2>/dev/null | grep -q "^50$"; then
    ./scripts/setup_pg.sh
fi

if [ ! -x "${ROOT_DIR}/target/release/rowtrap" ]; then
    RUSTFLAGS="-D warnings" cargo build --release
fi

PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [ ! -x "${PYTHON_BIN}" ]; then
    PYTHON_BIN="python3"
fi

PIDS=()
GO_BENCH_BIN="/tmp/rowtrap_go_bench_$$"
cleanup() {
    rm -f "${GO_BENCH_BIN}"
    for pid in "${PIDS[@]:-}"; do
        if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT

stop_all_daemons() {
    for pid in "${PIDS[@]:-}"; do
        if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    PIDS=()
}

wait_http() {
    local url="$1"
    for _ in $(seq 1 50); do
        if curl -fsS "${url}" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    echo "ERROR: Timed out waiting for ${url}" >&2
    exit 1
}

HAVE_GO_BENCH=0
if command -v go >/dev/null 2>&1; then
    (cd "${ROOT_DIR}/tests/drivers/go" && go build -o "${GO_BENCH_BIN}" ./bench)
    HAVE_GO_BENCH=1
fi

pkill -f "target/release/rowtrap" 2>/dev/null || true
sleep 0.3

echo "================================================================================"
echo " Rowtrap v1.0 EMPIRICAL BENCHMARK SUITE (0ms, 2ms RTT, AUDIT & 32-WORKER QPS)"
echo " Dataset: 10,000 users | 50,000 orders | 250,000 order_items | 5,000 products"
echo "================================================================================"
echo ""

# ------------------------------------------------------------------------------
# Benchmark A: Localhost 0ms RTT (Vanilla :5432 vs Rowtrap :6432)
# ------------------------------------------------------------------------------
./target/release/rowtrap proxy \
    --listen "${PGHOST}:${ROWTRAP_PORT}" \
    --upstream "${PGHOST}:${PGPORT}" \
    --sim-rtt-ms 0 \
    --metrics-listen "${PGHOST}:${METRICS_PORT}" >/tmp/rowtrap_bench_a.log 2>&1 &
PIDS+=("$!")
wait_http "http://${PGHOST}:${METRICS_PORT}/metrics"

if [ "${HAVE_GO_BENCH}" -eq 1 ]; then
    "${GO_BENCH_BIN}" \
        -label "BENCHMARK A1: Localhost 0ms RTT (Compiled Go pgx/v5 Wire Endpoint)" \
        -vanilla-port "${PGPORT}" \
        -rowtrap-port "${ROWTRAP_PORT}" \
        -metrics-url "http://${PGHOST}:${METRICS_PORT}" \
        -start-user 1 \
        -num-users 20 \
        -min-reduction-pct 85.0 \
        -min-p50-speedup 1.4
fi

"${PYTHON_BIN}" "${ROOT_DIR}/tests/orm_benchmark.py" compare \
    --label "BENCHMARK A2: Localhost 0ms RTT (Unmodified Python SQLAlchemy 2.0 ORM Endpoint)" \
    --vanilla-port "${PGPORT}" \
    --rowtrap-port "${ROWTRAP_PORT}" \
    --metrics-url "http://${PGHOST}:${METRICS_PORT}" \
    --start-user 1 \
    --num-users 20 \
    --min-reduction-pct 85.0

stop_all_daemons
sleep 0.2

# ------------------------------------------------------------------------------
# Benchmark B: Cloud RDS / Multi-AZ 2ms RTT (--sim-rtt-ms 2)
# Vanilla 2ms upstream RTT (zero-rewrite passthrough) vs Rowtrap 2ms upstream RTT
# ------------------------------------------------------------------------------
./target/release/rowtrap audit \
    --listen "${PGHOST}:${VANILLA_RTT_PORT}" \
    --upstream "${PGHOST}:${PGPORT}" \
    --sim-rtt-ms 2 \
    --window 3600 \
    --metrics-listen "${PGHOST}:${VANILLA_RTT_METRICS_PORT}" >/tmp/rowtrap_bench_b_vanilla.log 2>&1 &
PIDS+=("$!")

./target/release/rowtrap proxy \
    --listen "${PGHOST}:${ROWTRAP_PORT}" \
    --upstream "${PGHOST}:${PGPORT}" \
    --sim-rtt-ms 2 \
    --metrics-listen "${PGHOST}:${METRICS_PORT}" >/tmp/rowtrap_bench_b_rowtrap.log 2>&1 &
PIDS+=("$!")

wait_http "http://${PGHOST}:${VANILLA_RTT_METRICS_PORT}/metrics"
wait_http "http://${PGHOST}:${METRICS_PORT}/metrics"

"${PYTHON_BIN}" "${ROOT_DIR}/tests/orm_benchmark.py" compare \
    --label "BENCHMARK B1: Cloud RDS / Multi-AZ 2ms RTT (Unmodified SQLAlchemy 2.0 ORM Endpoint)" \
    --vanilla-port "${VANILLA_RTT_PORT}" \
    --rowtrap-port "${ROWTRAP_PORT}" \
    --metrics-url "http://${PGHOST}:${METRICS_PORT}" \
    --start-user 21 \
    --num-users 20 \
    --min-reduction-pct 85.0 \
    --min-p50-speedup 22.0 \
    --min-p99-speedup 15.0

if [ "${HAVE_GO_BENCH}" -eq 1 ]; then
    "${GO_BENCH_BIN}" \
        -label "BENCHMARK B2: Cloud RDS / Multi-AZ 2ms RTT (Compiled Go pgx/v5 Wire Endpoint)" \
        -vanilla-port "${VANILLA_RTT_PORT}" \
        -rowtrap-port "${ROWTRAP_PORT}" \
        -metrics-url "http://${PGHOST}:${METRICS_PORT}" \
        -start-user 41 \
        -num-users 20 \
        -min-reduction-pct 85.0 \
        -min-p50-speedup 30.0
fi

stop_all_daemons
sleep 0.2

# ------------------------------------------------------------------------------
# Benchmark C: Passive --audit Mode Terminal ROI Receipt
# ------------------------------------------------------------------------------
echo ""
echo "--------------------------------------------------------------------------------"
echo " BENCHMARK C: Passive Zero-Rewrite Wire-Tap Mode (rowtrap audit)"
echo "--------------------------------------------------------------------------------"
./target/release/rowtrap audit \
    --listen "${PGHOST}:${ROWTRAP_PORT}" \
    --upstream "${PGHOST}:${PGPORT}" \
    --window 60 \
    --metrics-listen "${PGHOST}:${METRICS_PORT}" >/tmp/rowtrap_bench_c_audit.out 2>&1 &
AUDIT_PID="$!"
PIDS+=("${AUDIT_PID}")
wait_http "http://${PGHOST}:${METRICS_PORT}/metrics"

"${PYTHON_BIN}" "${ROOT_DIR}/tests/orm_benchmark.py" audit-traffic \
    --rowtrap-port "${ROWTRAP_PORT}" \
    --metrics-url "http://${PGHOST}:${METRICS_PORT}" \
    --start-user 61 \
    --num-users 10

# Send SIGINT/SIGTERM to rowtrap audit so it prints its complete terminal ROI receipt on shutdown
kill -TERM "${AUDIT_PID}"
wait "${AUDIT_PID}" || true
PIDS=()

cat /tmp/rowtrap_bench_c_audit.out

# ------------------------------------------------------------------------------
# Benchmark D: 32-Worker Concurrent Throughput at 0ms Localhost RTT
# 640 Cold Distinct Users (20/worker * 32 workers = 224,640 frontend queries)
# Hard Gate: >= 3.0x total throughput (req/sec) AND >= 3.0x p99 latency speedup
# ------------------------------------------------------------------------------
if [ "${HAVE_GO_BENCH}" -eq 1 ]; then
    echo ""
    ./target/release/rowtrap proxy \
        --listen "${PGHOST}:${ROWTRAP_PORT}" \
        --upstream "${PGHOST}:${PGPORT}" \
        --sim-rtt-ms 0 \
        --metrics-listen "${PGHOST}:${METRICS_PORT}" >/tmp/rowtrap_bench_d.log 2>&1 &
    PIDS+=("$!")
    wait_http "http://${PGHOST}:${METRICS_PORT}/metrics"

    "${GO_BENCH_BIN}" \
        -label "BENCHMARK D: 32-Worker Concurrent Throughput @ 0ms Localhost RTT (640 Cold Users | 224,640 Queries)" \
        -vanilla-port "${PGPORT}" \
        -rowtrap-port "${ROWTRAP_PORT}" \
        -metrics-url "http://${PGHOST}:${METRICS_PORT}" \
        -concurrency 32 \
        -start-user 1 \
        -num-users 640 \
        -min-reduction-pct 85.0 \
        -min-p50-speedup 1.5 \
        -min-p99-speedup 3.0 \
        -min-throughput-speedup 3.0

    stop_all_daemons
fi
