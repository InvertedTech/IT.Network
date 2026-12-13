#!/usr/bin/env bash
# Clean-consumer test (docs/06-release.md, Phase 2 gate): packs IT.HyperDHT and IT.HyperDHT.Native with the built
# linux-x64 native assets into a temporary local feed, then restores, runs and publishes tests/consumer inside a clean
# .NET SDK container that has no native toolchain and no Node.js. The packages are test-only and never published.
#
# Usage: native/consumer-test.sh
# Requires: dotnet, docker, python3, and native/artifacts/linux-x64 (native/build-linux.sh).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# Pinned by digest: Ubuntu 24.04 (glibc 2.39), .NET SDK 10.0.405.
image="${ITNET_CONSUMER_IMAGE:-mcr.microsoft.com/dotnet/sdk@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd}"
suffix="consumertest"
version="0.0.0-$suffix"
# Local overrides (e.g. WSL driving Docker Desktop): ITNET_DOCKER=docker.exe, ITNET_CONSUMER_WORK=<dir on a shared
# drive> and ITNET_DOCKER_MOUNT=<the same dir as the Docker host sees it>. CI uses the defaults.
docker="${ITNET_DOCKER:-docker}"
if [ -n "${ITNET_CONSUMER_WORK:-}" ]; then
  work="$ITNET_CONSUMER_WORK"; rm -rf "$work"; mkdir -p "$work"
else
  work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fi
mount="${ITNET_DOCKER_MOUNT:-$work}"

for asset in libhyperdht.so libuv.so.1; do
  [ -f "$root/native/artifacts/linux-x64/$asset" ] || { echo "missing native/artifacts/linux-x64/$asset; run native/build-linux.sh first" >&2; exit 1; }
done

for project in IT.Network.Abstractions IT.HyperDHT.Native IT.HyperDHT; do
  dotnet pack "$root/src/$project" -c Release -p:IsPackable=true -p:VersionSuffix="$suffix" -o "$work/feed" --nologo -v:q
done

# The native package must carry exactly the claimed linux-x64 assets in the NuGet runtimes layout.
python3 - "$work/feed/IT.HyperDHT.Native.$version.nupkg" <<'PY'
import sys, zipfile
names = set(zipfile.ZipFile(sys.argv[1]).namelist())
native = sorted(n for n in names if n.startswith("runtimes/"))
print("native package assets:", native)
required = {"runtimes/linux-x64/native/libhyperdht.so", "runtimes/linux-x64/native/libuv.so.1"}
missing = required - names
if missing:
    sys.exit(f"missing from package: {sorted(missing)}")
PY

mkdir -p "$work/consumer"
cp "$root/tests/consumer/Consumer.csproj" "$root/tests/consumer/Program.cs" "$work/consumer/"
# IT.* packages may only come from the local feed (no dependency confusion); everything else from nuget.org.
cat > "$work/consumer/nuget.config" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="/work/feed" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="local"><package pattern="IT.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
XML

# Run as the invoking user so everything written under $work stays removable by the EXIT trap.
"$docker" run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$mount:/work" -w /work/consumer \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 -e NUGET_PACKAGES=/work/packages \
  -e ITNET_VERSION="$version" "$image" bash -euo pipefail -c '
    for tool in gcc cc c++ clang cmake make node npm; do
      if command -v "$tool" >/dev/null; then echo "image is not clean: $tool present" >&2; exit 1; fi
    done
    echo "clean image: $(. /etc/os-release && echo "$PRETTY_NAME"), $(ldd --version | head -1), SDK $(dotnet --version); no gcc/cc/c++/clang/cmake/make/node/npm"
    echo "== dotnet run (portable, runtimes/<rid>/native via deps.json)"
    dotnet run -c Release -p:ItNetPackageVersion="$ITNET_VERSION"
    echo "== dotnet publish -r linux-x64 (framework-dependent, RID-specific)"
    dotnet publish -c Release -r linux-x64 --self-contained false -p:ItNetPackageVersion="$ITNET_VERSION" -o /work/out --nologo -v:q
    ls /work/out | grep -E "hyperdht|libuv"
    /work/out/Consumer
  '
echo "consumer test passed"
