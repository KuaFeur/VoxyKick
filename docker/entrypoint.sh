#!/usr/bin/env bash
set -Eeuo pipefail

: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD must be configured}"
export PGDATA="${PGDATA:-/home/container/data/postgres}"
export POSTGRES_USER="${POSTGRES_USER:-voxykick}"
export POSTGRES_DB="${POSTGRES_DB:-voxykick}"

mkdir -p "$PGDATA"
chown postgres:postgres "$PGDATA"
chmod 700 "$PGDATA"

docker-entrypoint.sh postgres \
  -c listen_addresses=127.0.0.1 \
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
  gosu postgres pg_ctl -D "$PGDATA" -m fast stop >/dev/null 2>&1 || true
  if [[ -n "$APP_PID" ]]; then
    wait "$APP_PID" 2>/dev/null || true
  fi
  wait "$PG_PID" 2>/dev/null || true
}
trap shutdown EXIT INT TERM

until pg_isready -h 127.0.0.1 -p 5432 -U "$POSTGRES_USER" -d "$POSTGRES_DB" >/dev/null 2>&1; do
  if ! kill -0 "$PG_PID" 2>/dev/null; then
    echo "PostgreSQL exited before becoming ready" >&2
    exit 1
  fi
  sleep 1
done

gosu postgres /usr/local/bin/voxykick &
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
