#!/usr/bin/env bash
# Container test for the IT.Network relay image (apps/IT.Network.Relay/Dockerfile), linux-x64.
# Builds the bootstrap and relay images and runs them on a user-defined bridge, then checks:
#   - a usage error exits 64; a missing passphrase exits 66; the process runs as non-root; no compiler or SDK;
#   - --init-key creates the encrypted key in the /data volume, refuses to overwrite it, and the key survives a restart;
#   - the Docker HEALTHCHECK reports healthy;
#   - a pinned JS hyperdht 6.37.0 server (holepunching disabled, relayThrough = the relay) and a 6.29.1 client
#     (relayThrough, no fast-open or LAN path) exchange a verified echo, and the relay's heartbeat shows the pair and
#     the relayed bytes, so the payload went through the relay (end-to-end encrypted; the relay only forwards packets);
#   - SIGTERM (docker stop) shuts down cleanly with exit code 0.
# Requires docker and the interop oracles installed (npm ci --ignore-scripts in tests/interop/hyperdht-*).
# ITNET_DOCKER overrides the docker command (e.g. docker.exe from WSL); files are streamed as tar, no bind mounts.
set -euo pipefail

docker="${ITNET_DOCKER:-docker}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
boot_image="itnet-bootstrap:test"
image="itnet-relay:test"
node_image="node:24.21.0-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20"
net="itnet-relay-test-$$"
volume="$net-data"
prefix="10.231.38"
boot="$prefix.10"
relay_ip="$prefix.20"
port=49737
names=("$net-boot" "$net-relay" "$net-init" "$net-server" "$net-client" "$net-probe")
passphrase="relay-test-passphrase-$$-not-a-secret"

cleanup() {
  "$docker" rm -f "${names[@]}" >/dev/null 2>&1 || true
  "$docker" volume rm "$volume" >/dev/null 2>&1 || true
  "$docker" network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
# Captures the logs first: grep -q exiting early would SIGPIPE docker logs and trip pipefail.
log_has() { local out; out="$("$docker" logs "$1" 2>&1)"; grep -qF -- "$2" <<<"$out"; }
fail() { echo "FAIL: $*" >&2; for n in "${names[@]}"; do echo "--- logs $n" >&2; "$docker" logs "$n" >&2 2>&1 || true; done; exit 1; }

for d in "$root"/tests/interop/hyperdht-6.29.1 "$root"/tests/interop/hyperdht-6.37.0; do
  [ -d "$d/node_modules/hyperdht" ] || { echo "missing $d/node_modules; run npm ci --ignore-scripts" >&2; exit 1; }
done

context() {
  tar -C "$root" --exclude=.git --exclude=bin --exclude=obj --exclude=node_modules --exclude=./native/artifacts \
    --exclude=./tests --exclude=./docs -cf - .
}
echo "== docker build (context streamed from $root)"
context | "$docker" build --platform linux/amd64 -f apps/IT.HyperDHT.Bootstrap/Dockerfile -t "$boot_image" -
context | "$docker" build --platform linux/amd64 -f apps/IT.Network.Relay/Dockerfile -t "$image" -
"$docker" image inspect -f 'image {{.Id}} user={{.Config.User}} healthcheck={{.Config.Healthcheck.Test}}' "$image"

# Copies the test passphrase into a created (not yet started) container at $passfile. Production deployments mount it
# as a Docker secret at the image default /run/secrets/itnet-relay-passphrase; this throwaway value is world-readable
# so it does not depend on docker cp ownership handling.
passfile=/tmp/itnet-relay-passphrase
secret() {
  local dir; dir="$(mktemp -d)"
  printf '%s\n' "$passphrase" > "$dir/itnet-relay-passphrase"
  tar -C "$dir" --mode=0444 -cf - itnet-relay-passphrase | "$docker" cp - "$1:/tmp"
  rm -rf "$dir"
}

echo "== usage error exits 64, missing passphrase exits 66"
set +e; "$docker" run --rm "$image" >/dev/null 2>&1; code=$?; set -e
[ "$code" = 64 ] || fail "missing --bootstrap exited $code, expected 64"
set +e; "$docker" run --rm "$image" --print-public-key >/dev/null 2>&1; code=$?; set -e
[ "$code" = 66 ] || fail "missing passphrase exited $code, expected 66"

"$docker" network create --subnet "$prefix.0/24" "$net" >/dev/null
"$docker" volume create "$volume" >/dev/null

echo "== --init-key into volume $volume"
"$docker" create --name "$net-init" -v "$volume:/data" -e ITNET_RELAY_PASSPHRASE_FILE="$passfile" "$image" --init-key >/dev/null
secret "$net-init"
relay_pk="$("$docker" start -a "$net-init" | tail -n 1)"
[[ "$relay_pk" =~ ^[0-9a-f]{64}$ ]] || fail "--init-key printed '$relay_pk'"
echo "relay public key: $relay_pk"
set +e; "$docker" start -a "$net-init" >/dev/null 2>&1; code=$?; set -e
[ "$code" = 66 ] || fail "second --init-key exited $code, expected 66 (refuse to overwrite)"

echo "== start bootstrap at $boot:$port"
"$docker" run -d --name "$net-boot" --network "$net" --ip "$boot" --health-interval 2s "$boot_image" --host "$boot" --port "$port" >/dev/null

wait_healthy() { # <name>
  local status=""
  for _ in $(seq 1 90); do
    status="$("$docker" inspect -f '{{.State.Health.Status}}' "$1")"
    [ "$status" = healthy ] && return 0
    [ "$("$docker" inspect -f '{{.State.Running}}' "$1")" = true ] || fail "$1 exited"
    sleep 1
  done
  fail "$1 health is '$status' after 90s"
}
wait_healthy "$net-boot"

echo "== start relay at $relay_ip"
"$docker" create --name "$net-relay" --network "$net" --ip "$relay_ip" -v "$volume:/data" --health-interval 2s \
  -e ITNET_RELAY_BOOTSTRAP="$boot:$port" -e ITNET_RELAY_STATS_INTERVAL=2 -e ITNET_RELAY_PASSPHRASE_FILE="$passfile" "$image" >/dev/null
secret "$net-relay"
"$docker" start "$net-relay" >/dev/null
wait_healthy "$net-relay"
log_has "$net-relay" "Relay listening as $relay_pk" || fail "relay did not start with the key from the volume"
echo "relay healthy, listening as $relay_pk"

uid="$("$docker" exec "$net-relay" id -u)"
[ "$uid" != 0 ] || fail "relay runs as root"
if "$docker" exec "$net-relay" sh -c 'command -v gcc || command -v cc || command -v c++ || command -v clang' >/dev/null; then
  fail "runtime image contains a compiler"
fi
[ -z "$("$docker" exec "$net-relay" dotnet --list-sdks)" ] || fail "runtime image contains an SDK"
mode="$("$docker" exec "$net-relay" stat -c '%a %u' /data/relay.key)"
[ "$mode" = "600 $uid" ] || fail "key file mode/owner is '$mode', expected '600 $uid'"
echo "uid $uid, key file $mode, no compiler, no SDK"

oracle() { # <name> <ip> <version> <oracle args...>
  local name="$1" ip="$2" version="$3"; shift 3
  "$docker" create -i --name "$name" --network "$net" --ip "$ip" \
    -e ITNET_ORACLE_HOST="$ip" -e ITNET_ORACLE_BOOTSTRAP_HOST="$boot" -e ITNET_ORACLE_RELAY_THROUGH="$relay_pk" \
    -e NPM_CONFIG_UPDATE_NOTIFIER=false \
    "$node_image" node /interop/oracle.js "/interop/hyperdht-$version" "$port" "$@" >/dev/null
  tar -C "$root/tests" -cf - interop | "$docker" cp - "$name:/"
}

echo "== JS 6.37.0 server at $prefix.11 (holepunch disabled, relayThrough)"
seed="$(printf '43%.0s' $(seq 1 32))"
oracle "$net-server" "$prefix.11" 6.37.0 server "$seed"
"$docker" start "$net-server" >/dev/null
pk=""
for _ in $(seq 1 60); do
  pk="$("$docker" logs "$net-server" 2>/dev/null | sed -n 's/.*"event":"listening","publicKey":"\([0-9a-f]*\)".*/\1/p')"
  [ -n "$pk" ] && break
  sleep 1
done
[ -n "$pk" ] || fail "server did not announce within 60s"
echo "server listening: $pk"

echo "== JS 6.29.1 client at $prefix.12 connects through the relay"
length=262144
oracle "$net-client" "$prefix.12" 6.29.1 client "$pk" "$length"
client_out="$(timeout 120 "$docker" start -a "$net-client")" || fail "client failed: $client_out"
echo "$client_out"
echo "$client_out" | grep -q "\"event\":\"result\",\"length\":$length,\"echoed\":true" || fail "client echo not verified"

heartbeat=""
for _ in $(seq 1 30); do
  heartbeat="$("$docker" exec "$net-relay" cat /tmp/itnet-relay.health)"
  bytes="$(echo "$heartbeat" | sed -n 's/.*bytesRelayed=\([0-9]*\).*/\1/p')"
  total="$(echo "$heartbeat" | sed -n 's/.*pairsTotal=\([0-9]*\).*/\1/p')"
  [ "${total:-0}" -ge 1 ] && [ "${bytes:-0}" -ge $((2 * length)) ] && break
  sleep 1
done
echo "relay heartbeat: $heartbeat"
[ "${total:-0}" -ge 1 ] || fail "relay recorded no pair"
[ "${bytes:-0}" -ge $((2 * length)) ] || fail "relay forwarded $bytes bytes, expected at least $((2 * length)) (echo both ways)"
log_has "$net-relay" '"Message":"Relay statistics: ' || fail "missing statistics log"

echo "== restart keeps the relay key"
"$docker" restart -t 20 "$net-relay" >/dev/null
wait_healthy "$net-relay"
logs="$("$docker" logs "$net-relay" 2>&1)"
[ "$(grep -cF "Relay listening as $relay_pk" <<<"$logs")" -ge 2 ] || fail "relay key changed across restart"

echo "== SIGTERM shutdown"
"$docker" stop -t 20 "$net-relay" >/dev/null
code="$("$docker" inspect -f '{{.State.ExitCode}}' "$net-relay")"
[ "$code" = 0 ] || fail "relay exit code $code after SIGTERM"
log_has "$net-relay" "Shutting down" || fail "missing shutdown log"
logs="$("$docker" logs "$net-relay" 2>&1)"; tail -n 3 <<<"$logs"

echo "docker relay test passed"