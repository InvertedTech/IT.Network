#!/usr/bin/env bash
# Builds native assets for linux-x64, runs the ABI probe, the native tests and the IT.HyperDHT loopback tests with ITNET_REQUIRE_NATIVE=1.
# Usage: native/verify-linux.sh   (run from the repository root; needs cmake, ninja, gcc, pkg-config, libsodium-dev, dotnet)
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

rid="linux-x64"
native/build-linux.sh "native/artifacts/$rid"
gcc -std=c11 -Wall -Werror -Inative/hyperdht-cpp/include native/abi-probe/abi_probe.c -o native/artifacts/abi_probe
native/artifacts/abi_probe > native/artifacts/abi-probe.txt

export ITNET_REQUIRE_NATIVE=1
export ITNET_ABI_PROBE_OUTPUT="$root/native/artifacts/abi-probe.txt"
dotnet test --project tests/IT.Cryptography.Tests -c Release
dotnet test --project tests/IT.Identity.Tests -c Release
dotnet test --project tests/IT.HyperDHT.Native.Tests -c Release
dotnet test --project tests/IT.HyperDHT.Tests -c Release
dotnet test --project tests/IT.Network.TestHarness.Tests -c Release
dotnet test --project tests/IT.Network.NatProbe.Tests -c Release
dotnet test --project tests/IT.Network.Relay.Tests -c Release
dotnet test --project tests/IT.Network.Tests -c Release
