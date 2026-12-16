#!/usr/bin/env bash
# Builds libhyperdht (shared, with the pinned libsodium linked statically) and the pinned libuv (shared)
# for the current Linux RID.
# Usage: native/build-linux.sh <output-dir>
# Requires: cmake, ninja, pkg-config, make and a C/C++ toolchain. No system libsodium is used.
# libuv is built from the pinned submodule (v1.51.x) and shipped next to libhyperdht so only one
# libuv copy exists in the process (docs/evidence/phase1-upstream-audit.md, decision 3a).
# libsodium is built from the pinned submodule as a static PIC archive and its symbols are hidden in
# libhyperdht (--exclude-libs,ALL) so it cannot clash with another libsodium in the process.
# Both libraries link with full RELRO (-z relro -z now); native/scan-native.py enforces it.
set -euo pipefail

out="${1:?output directory required}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/hyperdht-cpp"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
out="$(cd "$out" && pwd)"

cmake -S "$src/deps/libuv" -B "$work/libuv" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DLIBUV_BUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX="$work/prefix" -DCMAKE_SHARED_LINKER_FLAGS='-Wl,-z,relro,-z,now'
cmake --build "$work/libuv"
cmake --install "$work/libuv"

# Static-only install: the prefix has libsodium.a but no .so, so the linker must use the archive.
cp -R "$src/deps/libsodium" "$work/libsodium-src"
(cd "$work/libsodium-src" && ./configure --prefix="$work/prefix" --disable-shared --enable-static --with-pic --quiet \
  && make -j"$(nproc)" >/dev/null && make install >/dev/null)

export PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig:$work/prefix/lib64/pkgconfig"
uv_version="$(pkg-config --modversion libuv)"
case "$uv_version" in
  1.51.*) ;;
  *) echo "libuv $uv_version is not the required 1.51.x" >&2; exit 1 ;;
esac
sodium_version="$(pkg-config --modversion libsodium)"
if [ "$(pkg-config --variable=libdir libsodium)" != "$work/prefix/lib" ]; then
  echo "pkg-config resolved a libsodium outside the build prefix" >&2; exit 1
fi

cmake -S "$src" -B "$work/hyperdht" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DHYPERDHT_BUILD_TESTS=OFF -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON -DCMAKE_INSTALL_RPATH='$ORIGIN' \
  -DCMAKE_SHARED_LINKER_FLAGS='-Wl,--exclude-libs,ALL -Wl,-z,relro,-z,now'
cmake --build "$work/hyperdht"
cp "$work/hyperdht/libhyperdht.so" "$out/libhyperdht.so"
cp -L "$work"/prefix/lib*/libuv.so.1 "$out/libuv.so.1"
echo "libuv $uv_version, libsodium $sodium_version (static)"
ls -l "$out"
