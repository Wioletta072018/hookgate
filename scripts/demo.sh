#!/usr/bin/env bash
set -euo pipefail

mkdir -p demo
# `make serve` takes the demo as ready only once this script has reached its end.
rm -f demo/.ready demo/hookgate.db* demo/admin-key.txt
trap 'rm -f demo/hookgate.db*' ERR
[ -s demo/secret.key ] || hookgate gen-secret-key > demo/secret.key
chmod 600 demo/secret.key
export HOOKGATE_DATABASE_URL="sqlite:///demo/hookgate.db"
HOOKGATE_SECRET_KEY="$(cat demo/secret.key)"
export HOOKGATE_SECRET_KEY
export HOOKGATE_LOG_LEVEL=WARNING
# Local receivers over plain HTTP, and short retries, so the demo ends in seconds.
export HOOKGATE_ALLOW_PRIVATE_DESTINATIONS=true HOOKGATE_ALLOW_HTTP_DESTINATIONS=true
export HOOKGATE_RETRY_SCHEDULE=1,1,1
# The breaker would pause the broken receiver for 30 s; the demo shows its dead letters instead.
export HOOKGATE_CIRCUIT_THRESHOLD=20

alembic -q upgrade head
hookgate demo
touch demo/.ready
