#!/usr/bin/env bash
# Coverage-guided fuzzing of the managed parsers and protocol endpoints that take untrusted input (tests/fuzz/
# IT.Network.Fuzz: multiplexer, negotiation, stream handshakes, identity records, peer IDs and recovery phrases,
# encrypted key files, HyperDHT reply values and both TLS handshake roles). The harness is published, the IT.*
# assemblies (plus BouncyCastle for the TLS targets) are instrumented with SharpFuzz, the corpora are seeded with
# valid inputs from the real encoders and every target runs under libFuzzer (libfuzzer-dotnet) for a fixed time.
# Any unexpected exception, hang or out-of-memory fails the run. Owner decision (docs/STATUS.md 8.7): fuzzing is
# required before 1.0.
# Usage: tests/fuzz/fuzz-managed.sh [seconds-per-target, default 60]
# Environment: ITNET_FUZZ_OUT keeps corpora, logs and crash artifacts (default: inside the work directory);
# ITNET_WORK_DIR keeps the build (it must not exist yet; by default a temporary directory is removed on exit);
# ITNET_FUZZ_TARGETS limits the run to a space-separated list of targets.
# Requires: dotnet (the SDK in global.json), clang with libFuzzer, git.
set -euo pipefail

seconds="${1:-60}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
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

# libfuzzer-dotnet (MIT) is the libFuzzer driver that runs the .NET process; pinned to a reviewed commit.
driver_commit=bd39d4e88d715ab460a929943645be2a186cde52
git init -q "$work/libfuzzer-dotnet"
git -C "$work/libfuzzer-dotnet" fetch -q --depth 1 https://github.com/Metalnem/libfuzzer-dotnet.git "$driver_commit"
git -C "$work/libfuzzer-dotnet" checkout -q FETCH_HEAD
[ "$(git -C "$work/libfuzzer-dotnet" rev-parse HEAD)" = "$driver_commit" ] || { echo "libfuzzer-dotnet pin mismatch" >&2; exit 1; }
clang -fsanitize=fuzzer -O1 "$work/libfuzzer-dotnet/libfuzzer-dotnet.cc" -o "$work/libfuzzer-dotnet/driver"

# The instrumenter must match the SharpFuzz package version in Directory.Packages.props.
sharpfuzz_version=$(grep -oP 'Include="SharpFuzz" Version="\K[^"]+' "$repo/Directory.Packages.props")
dotnet tool install SharpFuzz.CommandLine --version "$sharpfuzz_version" --tool-path "$work/tools" >/dev/null

dotnet publish "$here/IT.Network.Fuzz/IT.Network.Fuzz.csproj" -c Release -o "$work/plain" -nologo -v q
# Seeds come from the uninstrumented build; the instrumented copies are only run under libFuzzer.
dotnet "$work/plain/IT.Network.Fuzz.dll" seeds "$work/seeds"

# libFuzzer's edge map is 64K entries, so only the code under test is instrumented: the IT.* libraries (not the harness)
# and, for the TLS targets only, BouncyCastle, which parses the TLS records.
instrument() {
  local dir="$1"; shift
  cp -R "$work/plain" "$dir"
  for dll in "$@"; do
    "$work/tools/sharpfuzz" "$dir/$dll" >/dev/null
  done
}
it_dlls=$(cd "$work/plain" && ls IT.*.dll | grep -v '^IT\.Network\.Fuzz\.dll$')
# shellcheck disable=SC2086
instrument "$work/app" $it_dlls
# shellcheck disable=SC2086
instrument "$work/app-tls" $it_dlls BouncyCastle.Cryptography.dll

targets="${ITNET_FUZZ_TARGETS:-$(dotnet "$work/plain/IT.Network.Fuzz.dll" list | awk '{print $1}')}"
mkdir -p "$out/artifacts" "$out/logs"
failed=0
for target in $targets; do
  app="$work/app"
  case "$target" in tls-*) app="$work/app-tls" ;; esac
  mkdir -p "$out/corpus/$target"
  cp "$work/seeds/$target"/* "$out/corpus/$target/"
  echo "== $target (${seconds}s)"
  if ITNET_FUZZ_TARGET="$target" "$work/libfuzzer-dotnet/driver" --target_path=dotnet --target_arg="$app/IT.Network.Fuzz.dll" \
      -max_total_time="$seconds" -timeout=30 -rss_limit_mb=4096 -print_final_stats=1 \
      -artifact_prefix="$out/artifacts/$target-" "$out/corpus/$target" >"$out/logs/$target.log" 2>&1; then
    grep -E '^(stat::number_of_executed_units|stat::new_units_added|stat::peak_rss_mb)' "$out/logs/$target.log" || true
    grep -E '^#[0-9]+ +DONE' "$out/logs/$target.log" | tail -n 1 || true
  else
    echo "$target FAILED; log tail:" >&2
    tail -n 80 "$out/logs/$target.log" >&2
    failed=1
  fi
done
exit "$failed"
