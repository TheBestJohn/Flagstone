#!/usr/bin/env bash
# Runs every test against a throwaway Postgres in a container (podman, or docker), bound to
# 127.0.0.1 on a free port and removed afterwards. Extra arguments go to `cargo test`.
set -euo pipefail
cd "$(dirname "$0")/.."

engine=$(command -v podman || command -v docker || { echo "needs podman or docker" >&2; exit 1; })
image=${FLAGSTONE_TEST_POSTGRES:-docker.io/library/postgres:18-alpine}
password=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
name=flagstone-test-$$

"$engine" run -d --rm --name "$name" -e POSTGRES_PASSWORD="$password" -e POSTGRES_USER=flagstone \
  -p 127.0.0.1::5432 "$image" -c fsync=off -c max_connections=300 >/dev/null
trap '"$engine" rm -fv "$name" >/dev/null 2>&1 || true' EXIT
port=$("$engine" port "$name" 5432/tcp | head -1 | sed 's/.*://')
for _ in $(seq 60); do
  "$engine" exec "$name" pg_isready -U flagstone -q && break
  sleep 0.5
done
# pg_isready can pass before the server takes TCP connections from outside; give it a moment.
sleep 1

export FLAGSTONE_TEST_DATABASE_URL="postgres://flagstone:$password@127.0.0.1:$port/postgres"
export FLAGSTONE_TEST_CLIENT_SECRET=${FLAGSTONE_TEST_CLIENT_SECRET:-$(head -c 18 /dev/urandom | base64 | tr -d '/+=')}
cargo test --features flagstone/testing "$@"
