#!/usr/bin/env bash
# Prints linkage evidence for a built native directory: dependencies, RUNPATH, exported symbols and the libuv copy used.
set -euo pipefail
dir="${1:?native output directory required}"
cd "$dir"
readelf -d libhyperdht.so | grep -E 'NEEDED|RUNPATH|RPATH' || true
echo "hyperdht_* exports: $(nm -D --defined-only libhyperdht.so | grep -c ' T hyperdht_')"
echo "uv_* exports from libhyperdht (must be 0): $(nm -D --defined-only libhyperdht.so | grep -c ' T uv_' || true)"
ldd libhyperdht.so | grep -E 'uv|sodium' || true
