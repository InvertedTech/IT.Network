#!/usr/bin/env bash
# Builds the hyperdht-cpp fork's own libFuzzer targets (fuzz/CMakeLists.txt in the pinned fork: compact encoding, DHT
# RPC messages, handshake and holepunch messages, Noise payloads and handshakes, blind relay, Protomux and secret
# stream framing) with clang, AddressSanitizer and UndefinedBehaviorSanitizer, seeds the corpora with the fork's
# gen_seeds tool and runs every target for a fixed time. Any crash, sanitizer report, leak, timeout or out-of-memory
# fails the run. Owner decision (docs/STATUS.md 8.7): fuzzing is required before 1.0.
# Usage: native/fuzz-native.sh [seconds-per-target, default 60]
# Environment: ITNET_FUZZ_OUT names the directory that keeps corpora and crash artifacts (default: a temporary
# directory, removed on exit); ITNET_HYPERDHT_SRC may name another checkout of the pinned fork.
# Requires: clang/clang++ with libFuzzer, cmake, ninja, pkg-config, make.
set -euo pipefail

seconds="${1:-60}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# ITNET_WORK_DIR keeps the build for investigation (it must not exist yet); by default a temporary directory is removed.
if [ -n "${ITNET_WORK_DIR:-}" ]; then
  mkdir "$ITNET_WORK_DIR"
  work="$(cd "$ITNET_WORK_DIR" && pwd)"
else
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
fi
out="${ITNET_FUZZ_OUT:-$work/out}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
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

# The fork's fuzz project expects libuv and libsodium on the system paths (its udx target does not use the pkg-config
# include directories), so the pinned prefix is passed explicitly.
cmake -S "$src/fuzz" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_C_FLAGS="-I$work/prefix/include" -DCMAKE_CXX_FLAGS="-I$work/prefix/include" \
  -DCMAKE_BUILD_RPATH="$work/prefix/lib;$work/prefix/lib64" \
  -DCMAKE_EXE_LINKER_FLAGS="-L$work/prefix/lib -L$work/prefix/lib64"
cmake --build "$work/build"

targets=$(sed -n '/^set(FUZZ_TARGETS/,/^)/p' "$src/fuzz/CMakeLists.txt" | grep -oE 'fuzz_[a-z_]+')
[ -n "$targets" ] || { echo "no fuzz targets found" >&2; exit 1; }
for target in $targets; do mkdir -p "$out/corpus/$target"; done
"$work/build/gen_seeds" "$out/corpus" >/dev/null

export ASAN_OPTIONS='abort_on_error=1:detect_leaks=1'
export UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1'
mkdir -p "$out/artifacts" "$out/logs"
failed=0
for target in $targets; do
  echo "== $target (${seconds}s)"
  if "$work/build/$target" -max_total_time="$seconds" -timeout=10 -rss_limit_mb=2048 -print_final_stats=1 \
      -artifact_prefix="$out/artifacts/$target-" "$out/corpus/$target" >"$out/logs/$target.log" 2>&1; then
    grep -E '^(stat::number_of_executed_units|stat::new_units_added|stat::peak_rss_mb)' "$out/logs/$target.log" || true
    grep -E '^#[0-9]+ +DONE' "$out/logs/$target.log" | tail -n 1 || true
  else
    echo "$target FAILED; log tail:" >&2
    tail -n 60 "$out/logs/$target.log" >&2
    failed=1
  fi
done
exit "$failed"
