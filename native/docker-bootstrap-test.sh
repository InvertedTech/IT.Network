#!/usr/bin/env bash
# Container test for the IT.HyperDHT bootstrap image (apps/IT.HyperDHT.Bootstrap/Dockerfile), linux-x64.
# Builds the image, runs it on a user-defined bridge network at a fixed IP equal to its advertised --host, and checks:
#   - a usage error exits 64; the process runs as non-root; the runtime image has no compiler or SDK;
#   - the Docker HEALTHCHECK reports healthy;
#   - two third-party peers (pinned JS hyperdht oracles 6.37.0 and 6.29.1, each in its own container) that know only
#     the bootstrap address find each other through it and exchange an echoed, verified stream;
#   - SIGTERM (docker stop) shuts down cleanly with exit code 0.
# Requires docker and the interop oracles installed (npm ci --ignore-scripts in tests/interop/hyperdht-*).
# ITNET_DOCKER overrides the docker command (e.g. docker.exe from WSL); the build context and oracle files are
# streamed as tar, so no bind mounts are needed.
set -euo pipefail

docker="${ITNET_DOCKER:-docker}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="itnet-bootstrap:test"
node_image="node:24.21.0-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20"
net="itnet-bootstrap-test-$$"
prefix="10.231.37"
boot="$prefix.10"
port=49737
names=("$net-boot" "$net-server" "$net-client")

cleanup() {
  "$docker" rm -f "${names[@]}" >/dev/null 2>&1 || true
  "$docker" network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; for n in "${names[@]}"; do echo "--- logs $n" >&2; "$docker" logs "$n" >&2 2>&1 || true; done; exit 1; }

for d in "$root"/tests/interop/hyperdht-6.29.1 "$root"/tests/interop/hyperdht-6.37.0; do
  [ -d "$d/node_modules/hyperdht" ] || { echo "missing $d/node_modules; run npm ci --ignore-scripts" >&2; exit 1; }
done

echo "== docker build (context streamed from $root)"
tar -C "$root" --exclude=.git --exclude=bin --exclude=obj --exclude=node_modules --exclude=./native/artifacts \
  --exclude=./tests --exclude=./docs -cf - . \
  | "$docker" build --platform linux/amd64 -f apps/IT.HyperDHT.Bootstrap/Dockerfile -t "$image" -
"$docker" image inspect -f 'image {{.Id}} user={{.Config.User}} healthcheck={{.Config.Healthcheck.Test}}' "$image"

echo "== usage error exits 64"
set +e; "$docker" run --rm "$image" >/dev/null 2>&1; code=$?; set -e
[ "$code" = 64 ] || fail "missing --host exited $code, expected 64"

"$docker" network create --subnet "$prefix.0/24" "$net" >/dev/null

echo "== start bootstrap at $boot:$port (fixed IP on network $net)"
"$docker" run -d --name "$net-boot" --network "$net" --ip "$boot" --health-interval 2s "$image" --host "$boot" --port "$port" >/dev/null
status=""
for _ in $(seq 1 60); do
  status="$("$docker" inspect -f '{{.State.Health.Status}}' "$net-boot")"
  [ "$status" = healthy ] && break
  [ "$("$docker" inspect -f '{{.State.Running}}' "$net-boot")" = true ] || fail "bootstrap exited"
  sleep 1
done
[ "$status" = healthy ] || fail "bootstrap health is '$status' after 60s"
echo "health: $status"

uid="$("$docker" exec "$net-boot" id -u)"
[ "$uid" != 0 ] || fail "bootstrap runs as root"
echo "uid: $uid"
if "$docker" exec "$net-boot" sh -c 'command -v gcc || command -v cc || command -v c++ || command -v clang' >/dev/null; then
  fail "runtime image contains a compiler"
fi
[ -z "$("$docker" exec "$net-boot" dotnet --list-sdks)" ] || fail "runtime image contains an SDK"
echo "no compiler, no SDK in runtime image"

# The peers are directly reachable on this flat bridge, so they declare firewalled=false. With the default
# (firewalled=true) the JS peers take the holepunch path, which times out after the handshake on a flat bridge even with
# a pure-JS bootstrapper; that is a NAT-traversal question tracked in docs/STATUS.md, not a bootstrap-node one.
oracle() { # <name> <ip> <version> <oracle args...>
  local name="$1" ip="$2" version="$3"; shift 3
  "$docker" create -i --name "$name" --network "$net" --ip "$ip" \
    -e ITNET_ORACLE_HOST="$ip" -e ITNET_ORACLE_BOOTSTRAP_HOST="$boot" -e ITNET_ORACLE_FIREWALLED=false \
    -e NPM_CONFIG_UPDATE_NOTIFIER=false \
    "$node_image" node /interop/oracle.js "/interop/hyperdht-$version" "$port" "$@" >/dev/null
  tar -C "$root/tests" -cf - interop | "$docker" cp - "$name:/"
}

echo "== JS 6.37.0 server at $prefix.11"
seed="$(printf '42%.0s' $(seq 1 32))"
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

echo "== JS 6.29.1 client at $prefix.12 connects through the bootstrap"
length=65536
oracle "$net-client" "$prefix.12" 6.29.1 client "$pk" "$length"
client_out="$(timeout 120 "$docker" start -a "$net-client")" || fail "client failed: $client_out"
echo "$client_out"
echo "$client_out" | grep -q "\"event\":\"result\",\"length\":$length,\"echoed\":true" || fail "client echo not verified"
for _ in $(seq 1 20); do
  "$docker" logs "$net-server" 2>/dev/null | grep -q "\"event\":\"connection-ended\".*\"length\":$length" && break
  sleep 1
done
"$docker" logs "$net-server" | grep "connection-ended" || fail "server did not record the connection"

echo "== SIGTERM shutdown"
"$docker" stop -t 20 "$net-boot" >/dev/null
code="$("$docker" inspect -f '{{.State.ExitCode}}' "$net-boot")"
[ "$code" = 0 ] || fail "bootstrap exit code $code after SIGTERM"
"$docker" logs "$net-boot" 2>&1 | grep -q "Bootstrap node advertising $boot:$port (bound $boot:$port)" || fail "missing start log"
"$docker" logs "$net-boot" 2>&1 | grep -q "Shutting down" || fail "missing shutdown log"
"$docker" logs "$net-boot" 2>&1 | tail -n 3

echo "docker bootstrap test passed"
