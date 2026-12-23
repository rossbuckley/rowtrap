#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-default}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
PGDATABASE="${PGDATABASE:-rowtrap}"
TLS_PGPORT="${TLS_PGPORT:-55433}"
TLS_PGDATA="/tmp/rowtrap_pgdata_tls"
TLS_CERT_DIR="/tmp/rowtrap_tls_certs"

# macOS postmaster refuses to start ("postmaster became multithreaded during startup") when the
# inherited locale is unset or invalid. Pin a valid, deterministic locale for disposable instances.
export LC_ALL="${ROWTRAP_PG_LOCALE:-C}"
export LANG="${LC_ALL}"

seed_schema() {
    local target_host="$1"
    local target_port="$2"
    local target_user="$3"
    local target_db="$4"

    psql -h "${target_host}" -p "${target_port}" -U "${target_user}" -d postgres -v ON_ERROR_STOP=1 <<SQL >/dev/null
SELECT pg_terminate_backend(pid)
FROM pg_stat_activity
WHERE datname = '${target_db}' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS "${target_db}";
CREATE DATABASE "${target_db}";
SQL

    echo "[setup_pg] Seeding realistic e-commerce schema into ${target_host}:${target_port}/${target_db}..."
    psql -h "${target_host}" -p "${target_port}" -U "${target_user}" -d "${target_db}" -v ON_ERROR_STOP=1 -q -f "${SCRIPT_DIR}/seed.sql"
}

stop_tls_pg() {
    if [ -d "${TLS_PGDATA}" ]; then
        pg_ctl -D "${TLS_PGDATA}" stop -m immediate >/dev/null 2>&1 || true
        rm -rf "${TLS_PGDATA}"
    fi
}

setup_tls_pg() {
    echo "[setup_pg] Provisioning disposable TLS-enabled PostgreSQL (ssl=on) on ${PGHOST}:${TLS_PGPORT}..."
    stop_tls_pg
    rm -rf "${TLS_CERT_DIR}"
    mkdir -p "${TLS_CERT_DIR}"

    # Generate ephemeral CA and SAN server certificate (localhost + 127.0.0.1)
    openssl req -new -x509 -days 7 -nodes \
        -subj "/CN=Rowtrap Test Root CA" \
        -keyout "${TLS_CERT_DIR}/ca.key" \
        -out "${TLS_CERT_DIR}/ca.crt" >/dev/null 2>&1

    openssl req -new -nodes \
        -subj "/CN=localhost" \
        -keyout "${TLS_CERT_DIR}/server.key" \
        -out "${TLS_CERT_DIR}/server.csr" >/dev/null 2>&1

    cat > "${TLS_CERT_DIR}/v3_ext.cnf" <<EOF
subjectAltName = DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF

    openssl x509 -req -days 7 \
        -in "${TLS_CERT_DIR}/server.csr" \
        -CA "${TLS_CERT_DIR}/ca.crt" \
        -CAkey "${TLS_CERT_DIR}/ca.key" \
        -CAcreateserial \
        -extfile "${TLS_CERT_DIR}/v3_ext.cnf" \
        -out "${TLS_CERT_DIR}/server.crt" >/dev/null 2>&1

    chmod 600 "${TLS_CERT_DIR}/server.key"

    initdb -D "${TLS_PGDATA}" -U "${PGUSER}" --auth=trust --encoding=UTF8 --locale=C >/dev/null
    cp "${TLS_CERT_DIR}/server.crt" "${TLS_PGDATA}/server.crt"
    cp "${TLS_CERT_DIR}/server.key" "${TLS_PGDATA}/server.key"
    chmod 600 "${TLS_PGDATA}/server.key"

    cat >> "${TLS_PGDATA}/postgresql.conf" <<EOF
ssl = on
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
max_connections = 100
listen_addresses = '${PGHOST}'
port = ${TLS_PGPORT}
unix_socket_directories = '/tmp'
EOF

    pg_ctl -D "${TLS_PGDATA}" -l "${TLS_PGDATA}/postgres.log" start >/dev/null

    for _ in $(seq 1 40); do
        if psql "host=${PGHOST} port=${TLS_PGPORT} user=${PGUSER} dbname=postgres sslmode=require" -Atc "SHOW ssl;" 2>/dev/null | grep -q "^on$"; then
            break
        fi
        sleep 0.2
    done

    local ssl_state
    ssl_state="$(psql "host=${PGHOST} port=${TLS_PGPORT} user=${PGUSER} dbname=postgres sslmode=require" -Atc "SHOW ssl;")"
    if [ "${ssl_state}" != "on" ]; then
        echo "[setup_pg] ERROR: TLS PostgreSQL failed to start with ssl=on" >&2
        exit 1
    fi

    seed_schema "${PGHOST}" "${TLS_PGPORT}" "${PGUSER}" "${PGDATABASE}"
    echo "[setup_pg] TLS PostgreSQL ready on ${PGHOST}:${TLS_PGPORT} (ssl=on, certs in ${TLS_CERT_DIR})."
}

if [ "${MODE}" = "--stop-tls" ]; then
    stop_tls_pg
    rm -rf "${TLS_CERT_DIR}"
    exit 0
fi

if [ "${MODE}" = "--tls-only" ]; then
    setup_tls_pg
    exit 0
fi

echo "[setup_pg] Target PostgreSQL: ${PGUSER}@${PGHOST}:${PGPORT}/${PGDATABASE}"

pg_ready() {
    psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -d postgres -Atc "SELECT 1" >/dev/null 2>&1
}

if pg_ready; then
    echo "[setup_pg] Detected active PostgreSQL on ${PGHOST}:${PGPORT}; provisioning isolated database '${PGDATABASE}'..."
else
    echo "[setup_pg] No active PostgreSQL on ${PGHOST}:${PGPORT}; launching disposable instance..."
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        echo "[setup_pg] Starting Docker container rowtrap-pg (postgres:16-alpine) on port ${PGPORT}..."
        docker rm -f rowtrap-pg >/dev/null 2>&1 || true
        docker run -d \
            --name rowtrap-pg \
            -e POSTGRES_USER="${PGUSER}" \
            -e POSTGRES_HOST_AUTH_METHOD=trust \
            -e POSTGRES_DB=postgres \
            -p "${PGPORT}:5432" \
            postgres:16-alpine \
            postgres -c shared_preload_libraries=pg_stat_statements -c max_connections=200 >/dev/null
    else
        PGDATA="/tmp/rowtrap_pgdata"
        echo "[setup_pg] Starting local PostgreSQL via initdb/pg_ctl in ${PGDATA} on port ${PGPORT}..."
        if [ -d "${PGDATA}" ]; then
            pg_ctl -D "${PGDATA}" stop -m immediate >/dev/null 2>&1 || true
            rm -rf "${PGDATA}"
        fi
        initdb -D "${PGDATA}" -U "${PGUSER}" --auth=trust --encoding=UTF8 --locale=C >/dev/null
        pg_ctl -D "${PGDATA}" -o "-p ${PGPORT} -k /tmp -c max_connections=200" -l "${PGDATA}/postgres.log" start >/dev/null
    fi

    for _ in $(seq 1 40); do
        if pg_ready; then
            break
        fi
        sleep 0.25
    done
    if ! pg_ready; then
        echo "[setup_pg] ERROR: PostgreSQL failed to become ready on ${PGHOST}:${PGPORT}" >&2
        exit 1
    fi
fi

seed_schema "${PGHOST}" "${PGPORT}" "${PGUSER}" "${PGDATABASE}"

psql -h "${PGHOST}" -p "${PGPORT}" -U "${PGUSER}" -d "${PGDATABASE}" -c "
SELECT
    (SELECT count(*) FROM users) AS users,
    (SELECT count(*) FROM products) AS products,
    (SELECT count(*) FROM orders) AS orders,
    (SELECT count(*) FROM order_items) AS order_items,
    (SELECT count(*) FROM shipping_events) AS shipping_events;
"

if [ "${MODE}" = "--with-tls" ]; then
    setup_tls_pg
fi
echo "[setup_pg] Database '${PGDATABASE}' seeded and analyzed."
