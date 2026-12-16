#!/usr/bin/env bash
# Builds libhyperdht.dylib (with the pinned libsodium linked statically) and the pinned libuv.1.dylib (shared) for the
# current macOS RID (osx-x64 or osx-arm64), mirroring native/build-linux.sh.
# Usage: native/build-macos.sh <output-dir>
# Requires: Xcode command line tools, cmake, ninja, pkg-config, make. No system libsodium or libuv is used.
# - libuv 1.51.x is built from the pinned submodule and shipped beside libhyperdht (single libuv per process).
#   Both libraries use @rpath install names and libhyperdht's rpath is @loader_path, so it loads the copy beside it.
# - ld64 has no --exclude-libs, so an exported-symbols list limits libhyperdht's exports to the hyperdht_* C API;
#   the static libsodium (and C++) symbols stay hidden and cannot clash with another copy in the process.
set -euo pipefail

out="${1:?output directory required}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/hyperdht-cpp"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
out="$(cd "$out" && pwd)"
jobs="$(sysctl -n hw.ncpu)"
# Keep the deployment target explicit so the binaries do not silently require the build host's macOS version.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

cmake -S "$src/deps/libuv" -B "$work/libuv" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DLIBUV_BUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX="$work/prefix" -DCMAKE_INSTALL_NAME_DIR='@rpath'
cmake --build "$work/libuv"
cmake --install "$work/libuv"

cp -R "$src/deps/libsodium" "$work/libsodium-src"
(cd "$work/libsodium-src" && ./configure --prefix="$work/prefix" --disable-shared --enable-static --with-pic --quiet \
  && make -j"$jobs" >/dev/null && make install >/dev/null)

export PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig"
uv_version="$(pkg-config --modversion libuv)"
case "$uv_version" in
  1.51.*) ;;
  *) echo "libuv $uv_version is not the required 1.51.x" >&2; exit 1 ;;
esac
sodium_version="$(pkg-config --modversion libsodium)"
if [ "$(pkg-config --variable=libdir libsodium)" != "$work/prefix/lib" ]; then
  echo "pkg-config resolved a libsodium outside the build prefix" >&2; exit 1
fi
# Make sure the linker can only pick the static archive.
rm -f "$work"/prefix/lib/libsodium*.dylib

printf '_hyperdht_*\n' > "$work/exports.txt"
cmake -S "$src" -B "$work/hyperdht" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DHYPERDHT_BUILD_TESTS=OFF -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON -DCMAKE_INSTALL_RPATH='@loader_path' \
  -DCMAKE_INSTALL_NAME_DIR='@rpath' \
  -DCMAKE_SHARED_LINKER_FLAGS="-Wl,-exported_symbols_list,$work/exports.txt"
cmake --build "$work/hyperdht"
cp "$work/hyperdht/libhyperdht.dylib" "$out/libhyperdht.dylib"
cp -L "$work/prefix/lib/libuv.1.dylib" "$out/libuv.1.dylib"
echo "libuv $uv_version, libsodium $sodium_version (static), deployment target $MACOSX_DEPLOYMENT_TARGET"
ls -l "$out"