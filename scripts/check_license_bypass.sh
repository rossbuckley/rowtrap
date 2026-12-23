#!/usr/bin/env bash
# Regression check for the v1.0.0 licence bypass: a shipped `rowtrap` binary must trust only
# its embedded vendor public key. A key minted with any other keypair must be rejected (exit 3)
# even when ROWTRAP_LICENSE_PUBKEY_B64 is set, and the binary must not reference that variable.
#
# Usage: scripts/check_license_bypass.sh [BIN_DIR]   (default: target/release; needs rowtrap and
# rowtrap-keygen built in release mode)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${1:-${ROOT_DIR}/target/release}"
ROWTRAP="${BIN_DIR}/rowtrap"
KEYGEN="${BIN_DIR}/rowtrap-keygen"

for bin in "${ROWTRAP}" "${KEYGEN}"; do
    if [ ! -x "${bin}" ]; then
        echo "check_license_bypass: missing ${bin} (build with: cargo build --release --locked)" >&2
        exit 1
    fi
done

fail=0
pass() { echo "[PASS] $*"; }
flunk() { echo "[FAIL] $*" >&2; fail=1; }

# 1. The binary must not contain the override variable name at all. Scan the raw bytes:
#    macOS `strings` skips some sections and can miss it.
if LC_ALL=C grep -aq 'LICENSE_PUBKEY_B64' "${ROWTRAP}"; then
    flunk "rowtrap binary still references LICENSE_PUBKEY_B64"
else
    pass "rowtrap binary has no LICENSE_PUBKEY_B64 reference"
fi

# 2. A self-minted key must be rejected even with the old override variable set.
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
"${KEYGEN}" keypair --out "${WORK}/throwaway.key" >/dev/null
PUB="$("${KEYGEN}" pubkey --signing-key "${WORK}/throwaway.key")"
TOKEN="$("${KEYGEN}" mint --signing-key "${WORK}/throwaway.key" --tier pro --org "bypass-regression" \
    --features ci_gate,html_report 2>/dev/null)"

expect_rc() {
    local want="$1" label="$2"
    shift 2
    local rc=0
    "$@" >/dev/null 2>&1 || rc=$?
    if [ "${rc}" -eq "${want}" ]; then
        pass "${label} (exit ${rc})"
    else
        flunk "${label}: expected exit ${want}, got ${rc}"
    fi
}

echo '{"repository":{"private":true}}' > "${WORK}/private_event.json"

expect_rc 3 "license status rejects self-minted key with ROWTRAP_LICENSE_PUBKEY_B64 set" \
    env ROWTRAP_LICENSE_PUBKEY_B64="${PUB}" STRIDE_LICENSE_PUBKEY_B64="${PUB}" "${ROWTRAP}" license status --license-key "${TOKEN}"
expect_rc 3 "ci-gate --require-license rejects self-minted key with ROWTRAP_LICENSE_PUBKEY_B64 set" \
    env ROWTRAP_LICENSE_PUBKEY_B64="${PUB}" STRIDE_LICENSE_PUBKEY_B64="${PUB}" "${ROWTRAP}" ci-gate --require-license --license-key "${TOKEN}" -- true
expect_rc 3 "ci-gate on a private GitHub repo rejects self-minted ROWTRAP_LICENSE_KEY with override set" \
    env GITHUB_ACTIONS=true GITHUB_EVENT_PATH="${WORK}/private_event.json" \
    ROWTRAP_LICENSE_PUBKEY_B64="${PUB}" STRIDE_LICENSE_PUBKEY_B64="${PUB}" ROWTRAP_LICENSE_KEY="${TOKEN}" "${ROWTRAP}" ci-gate -- true
expect_rc 0 "license status without a key still reports community mode" \
    env -u ROWTRAP_LICENSE_KEY -u STRIDE_LICENSE_KEY "${ROWTRAP}" license status

if [ "${fail}" -ne 0 ]; then
    echo "check_license_bypass: FAILED" >&2
    exit 1
fi
echo "check_license_bypass: all checks passed"
