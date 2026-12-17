#!/usr/bin/env bash
# Clean-consumer test (docs/06-release.md): restores the IT.Network packages from a local feed and runs and publishes
# tests/consumer (raw HyperDHT stream plus a full-stack PQC adaptive session) inside a clean .NET SDK container that
# has no native toolchain and no Node.js. The packages are test-only and never published.
#
# Usage: native/consumer-test.sh [RID]
#   RID defaults to the host RID (native/rid.sh): linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, osx-x64 or
#   osx-arm64. The container architecture must match the Docker host.
# Environment:
#   ITNET_CONSUMER_FEED   an existing feed (native/pack.sh, version 0.0.0-$ITNET_CONSUMER_SUFFIX) instead of packing here
#   ITNET_CONSUMER_SUFFIX version suffix of that feed (default consumertest)
#   ITNET_CONSUMER_VERSION full package version of that feed (overrides 0.0.0-$ITNET_CONSUMER_SUFFIX)
#   ITNET_CONSUMER_IMAGE  override the pinned image
#   ITNET_CONSUMER_HOST=1 run on the host instead of a container (package layout only; the host is not clean). Implied
#                         for osx-x64 and osx-arm64.
# Requires: docker (except in host mode, which needs dotnet); without ITNET_CONSUMER_FEED also dotnet, python3 and native/artifacts/<rid>.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
rid="${1:-$("$root/native/rid.sh")}"
case "$rid" in
  # macOS hosted runners have no Docker, so osx-* runs on the host (ITNET_CONSUMER_HOST=1); not a clean machine.
  osx-x64|osx-arm64) default_image=""; ITNET_CONSUMER_HOST=1 ;;
  # Pinned multi-arch indexes, .NET SDK 10.0.405: Ubuntu 24.04 (glibc 2.39) and Alpine 3.25 (musl).
  linux-x64|linux-arm64) default_image="mcr.microsoft.com/dotnet/sdk@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd" ;;
  linux-musl-x64|linux-musl-arm64) default_image="mcr.microsoft.com/dotnet/sdk:10.0.405-alpine3.25@sha256:387c6d03fd3d1c40cbed7278696f4d14707462572cced757781090524d007048" ;;
  *) echo "unsupported consumer RID $rid" >&2; exit 2 ;;
esac
image="${ITNET_CONSUMER_IMAGE:-$default_image}"
suffix="${ITNET_CONSUMER_SUFFIX:-consumertest}"
version="${ITNET_CONSUMER_VERSION:-0.0.0-$suffix}"
# Local overrides (e.g. WSL driving Docker Desktop): ITNET_DOCKER=docker.exe, ITNET_CONSUMER_WORK=<dir on a shared
# drive> and ITNET_DOCKER_MOUNT=<the same dir as the Docker host sees it>. CI uses the defaults.
docker="${ITNET_DOCKER:-docker}"
if [ -n "${ITNET_CONSUMER_WORK:-}" ]; then
  work="$ITNET_CONSUMER_WORK"; rm -rf "$work"; mkdir -p "$work"
else
  work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fi
mount="${ITNET_DOCKER_MOUNT:-$work}"

if [ -n "${ITNET_CONSUMER_FEED:-}" ]; then
  mkdir -p "$work/feed"; cp "$ITNET_CONSUMER_FEED"/*.nupkg "$work/feed/"
else
  "$root/native/pack.sh" "$work/feed" "$suffix" "$rid"
fi

mkdir -p "$work/consumer"
cp "$root/tests/consumer/Consumer.csproj" "$root/tests/consumer/Program.cs" "$work/consumer/"
# InvertedTech.* packages may only come from the local feed (no dependency confusion); everything else from nuget.org.
cat > "$work/consumer/nuget.config" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="__FEED__" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="local"><package pattern="InvertedTech.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
XML

# The same steps run in the container (/work) or on the host ($work).
steps='
    echo "== dotnet run (portable, runtimes/<rid>/native via deps.json)"
    dotnet run -c Release -p:ItNetPackageVersion="$ITNET_VERSION"
    echo "== dotnet publish -r $ITNET_RID (framework-dependent, RID-specific)"
    dotnet publish -c Release -r "$ITNET_RID" --self-contained false -p:ItNetPackageVersion="$ITNET_VERSION" -o "$W/out" --nologo -v:q
    ls "$W/out" | grep -E "hyperdht|libuv"
    "$W/out/Consumer"
'

if [ "${ITNET_CONSUMER_HOST:-0}" = "1" ]; then
  sed -i.bak "s#__FEED__#$work/feed#" "$work/consumer/nuget.config" && rm "$work/consumer/nuget.config.bak"
  echo "host (not clean): $(uname -sm), SDK $(dotnet --version)"
  (cd "$work/consumer" && NUGET_PACKAGES="$work/packages" ITNET_VERSION="$version" ITNET_RID="$rid" W="$work" sh -euc "$steps")
  echo "consumer test passed ($rid, host; package layout only)"
  exit 0
fi

sed -i.bak "s#__FEED__#/work/feed#" "$work/consumer/nuget.config" && rm "$work/consumer/nuget.config.bak"
# Run as the invoking user so everything written under $work stays removable by the EXIT trap.
"$docker" run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$mount:/work" -w /work/consumer \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 -e NUGET_PACKAGES=/work/packages \
  -e ITNET_VERSION="$version" -e ITNET_RID="$rid" -e W=/work -e STEPS="$steps" "$image" sh -euc '
    for tool in gcc cc c++ clang cmake make node npm; do
      if command -v "$tool" >/dev/null; then echo "image is not clean: $tool present" >&2; exit 1; fi
    done
    libc="$( (ldd --version 2>&1 || true) | head -1)"
    echo "clean image: $(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m), $libc, SDK $(dotnet --version); no gcc/cc/c++/clang/cmake/make/node/npm"
    sh -euc "$STEPS"
  '
echo "consumer test passed ($rid)"
