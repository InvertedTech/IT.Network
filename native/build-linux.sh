#!/usr/bin/env bash
# Builds libhyperdht (shared) and the pinned libuv (shared) for the current Linux RID.
# Usage: native/build-linux.sh <output-dir>
# Requires: cmake, ninja, pkg-config, a C/C++ toolchain and libsodium >= 1.0.18 (libsodium-dev).
# libuv is built from the pinned submodule (v1.51.x) and shipped next to libhyperdht so only one
# libuv copy exists in the process (docs/evidence/phase1-upstream-audit.md, decision 3a).
set -euo pipefail

out="${1:?output directory required}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/hyperdht-cpp"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
out="$(cd "$out" && pwd)"

cmake -S "$src/deps/libuv" -B "$work/libuv" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DLIBUV_BUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX="$work/prefix"
cmake --build "$work/libuv"
cmake --install "$work/libuv"

export PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig:$work/prefix/lib64/pkgconfig"
uv_version="$(pkg-config --modversion libuv)"
case "$uv_version" in
  1.51.*) ;;
  *) echo "libuv $uv_version is not the required 1.51.x" >&2; exit 1 ;;
esac

cmake -S "$src" -B "$work/hyperdht" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DHYPERDHT_BUILD_TESTS=OFF -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON -DCMAKE_INSTALL_RPATH='$ORIGIN'
cmake --build "$work/hyperdht"
cp "$work/hyperdht/libhyperdht.so" "$out/libhyperdht.so"
cp -L "$work"/prefix/lib*/libuv.so.1 "$out/libuv.so.1"
echo "libuv $uv_version"
ls -l "$out"
