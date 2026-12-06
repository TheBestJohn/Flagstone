#!/usr/bin/env bash
# Signs in through a real OIDC provider: starts Ory Hydra (in memory, dev mode, bound to
# 127.0.0.1) and Postgres in containers, then runs tests/hydra.rs. Both are removed afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

engine=$(command -v podman || command -v docker || { echo "needs podman or docker" >&2; exit 1; })
hydra_image=${FLAGSTONE_TEST_HYDRA_IMAGE:-docker.io/oryd/hydra:v2.3.0}
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
public=$(free_port); admin=$(free_port); login=$(free_port)
name=flagstone-hydra-$$

"$engine" run -d --rm --name "$name" \
  -p "127.0.0.1:$public:4444" -p "127.0.0.1:$admin:4445" \
  -e DSN=memory \
  -e URLS_SELF_ISSUER="http://127.0.0.1:$public" \
  -e URLS_LOGIN="http://127.0.0.1:$login/login" \
  -e URLS_CONSENT="http://127.0.0.1:$login/consent" \
  -e SECRETS_SYSTEM="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" \
  "$hydra_image" serve all --dev >/dev/null
trap '"$engine" rm -fv "$name" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 60); do
  curl -fs "http://127.0.0.1:$public/health/ready" >/dev/null 2>&1 && break
  sleep 0.5
done

export FLAGSTONE_TEST_HYDRA_PUBLIC="http://127.0.0.1:$public"
export FLAGSTONE_TEST_HYDRA_ADMIN="http://127.0.0.1:$admin"
export FLAGSTONE_TEST_LOGIN_PORT=$login
export FLAGSTONE_TEST_HYDRA_SECRET=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
scripts/test.sh --test hydra -- --ignored "$@"
