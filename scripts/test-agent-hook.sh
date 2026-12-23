#!/usr/bin/env bash
# Tests scripts/agent-hook.sh and the commands in skills/rowtrap-gate/SKILL.md against a real rowtrap
# binary and a real PostgreSQL. The checks are in tests/agent_hook_test.py.
#
#   ./scripts/test-agent-hook.sh
#
# Needs git, jq, Python with psycopg, `cargo build --release`, and the database from setup_pg.sh.
# DATABASE_URL is ignored on purpose: the tests create and drop a schema, so they only use the
# database named by PGHOST, PGPORT, PGUSER and PGDATABASE. Other settings:
#   ROWTRAP_BIN   the rowtrap binary to test (default: target/release/rowtrap)
#   HOOK_BASH    the bash that runs the hook (default: /bin/bash, which is 3.2 on macOS)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROWTRAP_BIN="${ROWTRAP_BIN:-${ROOT_DIR}/target/release/rowtrap}"
PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
if [ ! -x "${PYTHON_BIN}" ]; then PYTHON_BIN="python3"; fi

fail() {
    echo "test-agent-hook.sh: $1" >&2
    exit 1
}

for tool in git jq "${PYTHON_BIN}"; do
    command -v "${tool}" >/dev/null 2>&1 || fail "${tool} is not installed."
done
[ -x "${ROWTRAP_BIN}" ] || fail "no rowtrap binary at ${ROWTRAP_BIN}. Run: cargo build --release"
"${PYTHON_BIN}" -c 'import psycopg' 2>/dev/null || fail "Python needs psycopg. Run: pip install 'psycopg[binary]'"

export ROWTRAP_BIN
exec "${PYTHON_BIN}" "${ROOT_DIR}/tests/agent_hook_test.py"
