#!/usr/bin/env bash
# Prints linkage evidence for a built native directory: dependencies, RUNPATH, exported symbols and the libuv copy used.
set -euo pipefail
dir="${1:?native output directory required}"
cd "$dir"
[ -f libhyperdht.so ] || { echo "libhyperdht.so not found in $dir" >&2; exit 1; }
readelf -d libhyperdht.so | grep -E 'NEEDED|RUNPATH|RPATH' || true
echo "hyperdht_* exports: $(nm -D --defined-only libhyperdht.so | grep -c ' T hyperdht_')"
echo "uv_* exports from libhyperdht (must be 0): $(nm -D --defined-only libhyperdht.so | grep -c ' T uv_' || true)"
echo "sodium_* exports from libhyperdht (must be 0): $(nm -D --defined-only libhyperdht.so | grep -c ' sodium_\| crypto_' || true)"
if readelf -d libhyperdht.so | grep -q 'libsodium'; then echo "libhyperdht must not depend on a shared libsodium" >&2; exit 1; fi
ldd libhyperdht.so | grep -E 'uv|sodium' || true
