#!/usr/bin/env bash
# Regenerates src/IT.HyperDHT.Native/Generated from the pinned upstream header.
# Usage: native/generate-bindings.sh [output-dir]   (default: src/IT.HyperDHT.Native/Generated)
# Requires: dotnet (tool restored from dotnet-tools.json), clang (for its resource directory).
# Bindings are always generated for the linux-x64 data model; per-RID layout is verified by the ABI probe.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/src/IT.HyperDHT.Native/Generated}"
header="native/hyperdht-cpp/include/hyperdht/hyperdht.h"

cd "$root"
dotnet tool restore
mkdir -p "$out"
rm -f "$out"/*.cs
dotnet tool run ClangSharpPInvokeGenerator -- \
  -f "$header" -x c -n IT.HyperDHT.Native.Interop -l hyperdht -m HyperDhtNative \
  -o "$out" -c file=multi codegen=latest --traverse "$header" \
  --target x86_64-pc-linux-gnu -rd "$(clang -print-resource-dir)"
