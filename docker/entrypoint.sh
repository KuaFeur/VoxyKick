#!/usr/bin/env bash
set -Eeuo pipefail

: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD must be configured}"
export PGDATA="${PGDATA:-/home/container/data/postgres}"
export POSTGRES_USER="${POSTGRES_USER:-voxykick}"
export POSTGRES_DB="${POSTGRES_DB:-voxykick}"

mkdir -p "$PGDATA"

# Pelican/Wings normally starts containers as its unprivileged "container"
# user. In that mode the postgres account from the base image is not visible
# and chown/gosu postgres cannot work. Use the container's own UID for both
# PostgreSQL and VoxyKick; the mounted server directory is owned by that UID.
if [[ "$(id -u)" -eq 0 ]]; then
  chown postgres:postgres "$PGDATA"
  chmod 700 "$PGDATA"
  DB_USER=(gosu postgres)
else
  chmod 700 "$PGDATA" 2>/dev/null || true
  DB_USER=()
fi

docker-entrypoint.sh postgres \
  -c listen_addresses=127.0.0.1 \
  -c unix_socket_directories="$PGDATA" \
  -c max_connections=20 \
  -c shared_buffers=64MB \
  -c effective_cache_size=256MB \
  -c work_mem=4MB \
  -c maintenance_work_mem=32MB \
  -c max_wal_size=256MB &
PG_PID=$!
APP_PID=""

shutdown() {
  trap - EXIT INT TERM
  if [[ -n "$APP_PID" ]] && kill -0 "$APP_PID" 2>/dev/null; then
    kill -TERM "$APP_PID" 2>/dev/null || true
  fi
  "${DB_USER[@]}" pg_ctl -D "$PGDATA" -m fast stop >/dev/null 2>&1 || true
  if [[ -n "$APP_PID" ]]; then
    wait "$APP_PID" 2>/dev/null || true
  fi
  wait "$PG_PID" 2>/dev/null || true
}
trap shutdown EXIT INT TERM

# Wait for the maintenance database first. An existing PGDATA volume may
# have been initialized before POSTGRES_DB was configured, so the application
# database is not guaranteed to exist even when PostgreSQL itself is healthy.
until pg_isready -h 127.0.0.1 -p 5432 -U "$POSTGRES_USER" -d postgres >/dev/null 2>&1; do
  if ! kill -0 "$PG_PID" 2>/dev/null; then
    echo "PostgreSQL exited before becoming ready" >&2
    exit 1
  fi
  sleep 1
done

if ! "${DB_USER[@]}" psql -h 127.0.0.1 -U "$POSTGRES_USER" -d postgres -tAc \
  "SELECT 1 FROM pg_database WHERE datname = '$POSTGRES_DB'" | grep -q 1; then
  "${DB_USER[@]}" createdb -h 127.0.0.1 -U "$POSTGRES_USER" "$POSTGRES_DB"
fi

"${DB_USER[@]}" /usr/local/bin/voxykick &
APP_PID=$!

# Keep the container supervised: an unexpected PostgreSQL exit must not leave
# a live HTTP process in a permanently degraded container (or vice versa).
while kill -0 "$APP_PID" 2>/dev/null && kill -0 "$PG_PID" 2>/dev/null; do
  sleep 1
done

if ! kill -0 "$APP_PID" 2>/dev/null; then
  wait "$APP_PID" || status=$?
  echo "VoxyKick application exited; stopping the container." >&2
  exit "${status:-1}"
fi

if ! kill -0 "$PG_PID" 2>/dev/null; then
  wait "$PG_PID" || status=$?
  echo "PostgreSQL exited; stopping the container." >&2
  exit "${status:-1}"
fi
