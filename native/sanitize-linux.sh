#!/usr/bin/env bash
# Builds the hyperdht-cpp fork and its unit tests with AddressSanitizer (LeakSanitizer included) and
# UndefinedBehaviorSanitizer, then runs the whole unit suite (ctest -L unit). Any sanitizer report aborts the test
# that triggered it, so the run fails. Owner decision (docs/STATUS.md 8.7): required before 1.0.
# Usage: native/sanitize-linux.sh [extra ctest arguments...]
# Requires: cmake, ninja, pkg-config, make, a C/C++ toolchain with sanitizer runtimes, git (googletest is fetched at
# the version pinned by the fork) and node/npm for the five JS cross-tests (their pinned dependencies come from
# test/js/package-lock.json). libuv and libsodium are the same pinned submodules as in build-linux.sh; they are not
# instrumented, but every allocation they make goes through the ASan allocator.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# ITNET_WORK_DIR keeps the build for investigation (it must not exist yet); by default a temporary directory is removed.
if [ -n "${ITNET_WORK_DIR:-}" ]; then
  mkdir "$ITNET_WORK_DIR"
  work="$(cd "$ITNET_WORK_DIR" && pwd)"
else
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
fi
# A copy, so npm ci and the build never write into the submodule. ITNET_HYPERDHT_SRC may name another checkout
# of the pinned fork (for example a Linux clone when the repository is checked out on Windows with CRLF).
cp -R "${ITNET_HYPERDHT_SRC:-$here/hyperdht-cpp}" "$work/src"
src="$work/src"

cmake -S "$src/deps/libuv" -B "$work/libuv" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DLIBUV_BUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX="$work/prefix" >/dev/null
cmake --build "$work/libuv" >/dev/null
cmake --install "$work/libuv" >/dev/null
(cd "$src/deps/libsodium" && ./configure --prefix="$work/prefix" --disable-shared --enable-static --with-pic --quiet \
  && make -j"$(nproc)" >/dev/null && make install >/dev/null)

export PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig:$work/prefix/lib64/pkgconfig"
case "$(pkg-config --modversion libuv)" in
  1.51.*) ;;
  *) echo "libuv $(pkg-config --modversion libuv) is not the required 1.51.x" >&2; exit 1 ;;
esac

if command -v npm >/dev/null; then
  (cd "$src/test/js" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error)
fi

sanitize='-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer'
cmake -S "$src" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=Debug -DHYPERDHT_BUILD_TESTS=ON \
  -DCMAKE_C_FLAGS="$sanitize" -DCMAKE_CXX_FLAGS="$sanitize" \
  -DCMAKE_EXE_LINKER_FLAGS="$sanitize" -DCMAKE_SHARED_LINKER_FLAGS="$sanitize" \
  -DCMAKE_BUILD_RPATH="$work/prefix/lib;$work/prefix/lib64"
cmake --build "$work/build"

# Every test binary must carry the ASan runtime, or the run would prove nothing.
for binary in "$work"/build/test_*; do
  [ -x "$binary" ] || continue
  # grep reads all of nm's output: with grep -q, nm can die of SIGPIPE and pipefail would report a false negative.
  if ! nm -C "$binary" 2>/dev/null | grep '__asan_init' >/dev/null; then
    echo "$binary is not built with AddressSanitizer" >&2; exit 1
  fi
done

export ASAN_OPTIONS='detect_leaks=1:abort_on_error=1:detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1'
export UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1'
export LSAN_OPTIONS='report_objects=1'
cd "$work/build"
ctest -L unit --output-on-failure --timeout 600 "$@"
