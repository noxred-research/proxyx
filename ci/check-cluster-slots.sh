#!/usr/bin/env bash
# A standalone Redis cannot answer CLUSTER KEYSLOT. Keep the normal test DB isolated.
set -euo pipefail

node=$(docker run -d --rm -p 127.0.0.1::6379 --tmpfs /data \
    valkey/valkey:8.1.3-alpine valkey-server --cluster-enabled yes \
    --cluster-config-file /data/nodes.conf --save '' --appendonly no)
trap 'docker rm -f "$node" >/dev/null' EXIT
cli() { docker exec "$node" valkey-cli -e "$@"; }

for _ in {1..30}; do
    if cli ping 2>/dev/null | grep -q PONG; then break; fi
    sleep 1
done
cli cluster addslotsrange 0 16383
for _ in {1..30}; do
    if cli cluster info | grep -q '^cluster_state:ok'; then
        endpoint=$(docker port "$node" 6379/tcp)
        PROXYX_TEST_CLUSTER_URL="redis://$endpoint/0" \
            cargo test --locked -p proxyx-store --test cluster_slots -- --nocapture
        exit 0
    fi
    sleep 1
done
cli cluster info >&2
exit 1
