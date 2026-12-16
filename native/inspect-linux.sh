#!/usr/bin/env bash
# Prints linkage evidence for a built native directory: dependencies, RUNPATH, exported symbols and the libuv copy used.
# Supports Linux (libhyperdht.so) and macOS (libhyperdht.dylib) and fails if the export policy is violated.
set -euo pipefail
dir="${1:?native output directory required}"
cd "$dir"
if [ -f libhyperdht.so ]; then
  readelf -d libhyperdht.so | grep -E 'NEEDED|RUNPATH|RPATH' || true
  exports="$(nm -D --defined-only libhyperdht.so)"
  echo "hyperdht_* exports: $(grep -c ' T hyperdht_' <<<"$exports")"
  uv="$(grep -c ' T uv_' <<<"$exports" || true)"
  sodium="$(grep -c ' sodium_\| crypto_' <<<"$exports" || true)"
  if readelf -d libhyperdht.so | grep -q 'libsodium'; then echo "libhyperdht must not depend on a shared libsodium" >&2; exit 1; fi
  ldd libhyperdht.so | grep -E 'uv|sodium' || true
elif [ -f libhyperdht.dylib ]; then
  otool -L libhyperdht.dylib
  otool -l libhyperdht.dylib | grep -A2 LC_RPATH | grep path || true
  exports="$(nm -gU libhyperdht.dylib)"
  echo "hyperdht_* exports: $(grep -c ' T _hyperdht_' <<<"$exports")"
  echo "other exports (must be 0): $(grep -vc ' T _hyperdht_' <<<"$exports" || true)"
  uv="$(grep -c ' _uv_' <<<"$exports" || true)"
  sodium="$(grep -c ' _sodium_\| _crypto_' <<<"$exports" || true)"
  if otool -L libhyperdht.dylib | grep -q 'libsodium'; then echo "libhyperdht must not depend on a shared libsodium" >&2; exit 1; fi
  if ! otool -L libhyperdht.dylib | grep -q '@rpath/libuv.1.dylib'; then echo "libhyperdht must load libuv through @rpath" >&2; exit 1; fi
else
  echo "no libhyperdht.so or libhyperdht.dylib in $dir" >&2; exit 1
fi
echo "uv_* exports from libhyperdht (must be 0): $uv"
echo "sodium_* exports from libhyperdht (must be 0): $sodium"
if [ "$uv" != 0 ] || [ "$sodium" != 0 ]; then echo "libhyperdht exports libuv or libsodium symbols" >&2; exit 1; fi