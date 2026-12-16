#!/usr/bin/env bash
# Builds the native assets for the current Unix RID (native/rid.sh), runs the ABI probe, the native tests and the
# managed integration tests with ITNET_REQUIRE_NATIVE=1, so a missing or unloadable native asset fails instead of
# skipping. Linux (glibc and musl) uses native/build-linux.sh; macOS uses native/build-macos.sh.
# Usage: native/verify-unix.sh   (from any directory; needs cmake, ninja, a C/C++ toolchain, pkg-config, make, dotnet)
# ITNET_VERIFY_TESTS overrides the test projects (space separated), for example on hosts without some prerequisites.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

rid="$(native/rid.sh)"
echo "verify: RID $rid"
case "$rid" in
  osx-*) native/build-macos.sh "native/artifacts/$rid" ;;
  *) native/build-linux.sh "native/artifacts/$rid" ;;
esac
"${CC:-cc}" -std=c11 -Wall -Werror -Inative/hyperdht-cpp/include native/abi-probe/abi_probe.c -o native/artifacts/abi_probe
native/artifacts/abi_probe > native/artifacts/abi-probe.txt

export ITNET_REQUIRE_NATIVE=1
export ITNET_ABI_PROBE_OUTPUT="$root/native/artifacts/abi-probe.txt"
default_tests="IT.Cryptography.Tests IT.Identity.Tests IT.HyperDHT.Native.Tests IT.HyperDHT.Tests IT.Network.TestHarness.Tests IT.Network.NatProbe.Tests IT.Network.Relay.Tests IT.Network.Tests"
for project in ${ITNET_VERIFY_TESTS:-$default_tests}; do
  dotnet test --project "tests/$project" -c Release
done
echo "verify: $rid passed"