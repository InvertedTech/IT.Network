#!/usr/bin/env bash
# Network isolation test (Linux): runs native/isolation-test/isolation_probe.c under strace and fails if
# any UDP/TCP destination is not loopback. A positive control requires at least one loopback send per
# scenario, so a probe that sends nothing cannot pass.
# Usage: native/isolation-test.sh <native-lib-dir> [include-dir] [scenario...]
#   native-lib-dir  directory with libhyperdht.so and libuv.so.1 (e.g. native/artifacts/linux-x64)
#   include-dir     hyperdht include directory (default: native/hyperdht-cpp/include)
#   scenario        no-seed silent-seed testnet (default: all; testnet needs hyperdht_create_bootstrapper)
# Set ITNET_ISOLATION_EXPECT_LEAK=1 for the negative control: the run then fails unless a leak is detected.
# Requires: gcc, strace.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lib="$(cd "${1:?native lib directory required}" && pwd)"
inc="$(cd "${2:-$root/native/hyperdht-cpp/include}" && pwd)"
shift $(( $# >= 2 ? 2 : 1 ))
scenarios=("$@")
expect_leak="${ITNET_ISOLATION_EXPECT_LEAK:-0}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

defs=()
if grep -q 'hyperdht_create_bootstrapper' "$inc/hyperdht/hyperdht.h"; then defs+=(-DHAVE_BOOTSTRAPPER); fi
if [ ${#scenarios[@]} -eq 0 ]; then
  scenarios=(no-seed silent-seed)
  if [ ${#defs[@]} -gt 0 ]; then scenarios+=(testnet); fi
fi

uvinc="$root/native/hyperdht-cpp/deps/libuv/include"
gcc -std=c11 -D_GNU_SOURCE -Wall -Werror "${defs[@]}" -I"$inc" -I"$uvinc" -DHYPERDHT_SHARED \
  "$root/native/isolation-test/isolation_probe.c" -o "$work/isolation_probe" \
  -L"$lib" -l:libhyperdht.so -l:libuv.so.1 -Wl,-rpath,"$lib"

leaks_total=0
failed=0
for s in "${scenarios[@]}"; do
  echo "== scenario: $s"
  set +e
  strace -f -v -qq -s 0 -e trace=sendto,sendmsg,sendmmsg,connect -o "$work/$s.trace" "$work/isolation_probe" "$s"
  rc=$?
  set -e
  # Every IPv4/IPv6 destination named in a traced send/connect call.
  grep -oE 'inet_addr\("[0-9.]+"\)|inet_pton\(AF_INET6, "[^"]+"' "$work/$s.trace" \
    | sed -E 's/inet_addr\("([^"]+)"\)/\1/; s/inet_pton\(AF_INET6, "([^"]+)"/\1/' > "$work/$s.dest" || true
  loopback=$(grep -cE '^(127\.|::1$|::ffff:127\.)' "$work/$s.dest" || true)
  leaks=$(grep -vE '^(127\.|::1$|::ffff:127\.)' "$work/$s.dest" || true)
  leak_count=$(printf '%s' "$leaks" | grep -c . || true)
  echo "   probe exit $rc; loopback destinations: $loopback; non-loopback destinations: $leak_count"
  if [ "$leak_count" -gt 0 ]; then
    echo "   non-loopback destinations (unique):"; printf '%s\n' "$leaks" | sort | uniq -c | sed 's/^/     /'
  fi
  leaks_total=$((leaks_total + leak_count))
  if [ "$expect_leak" != "1" ]; then
    if [ "$rc" -ne 0 ]; then echo "   FAIL: probe exited $rc"; failed=1; fi
    if [ "$leak_count" -gt 0 ]; then echo "   FAIL: traffic left loopback"; failed=1; fi
    if [ "$s" != "no-seed" ] && [ "$loopback" -eq 0 ]; then echo "   FAIL: positive control, no loopback traffic traced"; failed=1; fi
  fi
done

if [ "$expect_leak" = "1" ]; then
  if [ "$leaks_total" -gt 0 ]; then echo "negative control: leak detected as expected"; exit 0; fi
  echo "negative control FAILED: no leak detected"; exit 1
fi
if [ "$failed" -ne 0 ]; then echo "isolation test FAILED"; exit 1; fi
echo "isolation test passed: no non-loopback destinations"
