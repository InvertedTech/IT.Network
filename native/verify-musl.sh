#!/usr/bin/env bash
# Verifies the linux-musl RID of the host architecture (linux-musl-x64 or linux-musl-arm64) inside the pinned Alpine
# .NET SDK image: builds the native assets with native/build-linux.sh, runs the ABI probe and the managed integration
# tests with ITNET_REQUIRE_NATIVE=1 (native/verify-unix.sh), then copies the assets to native/artifacts/<rid>/.
# Sources are streamed into the container as a tar (no bind mount), so this works with docker or docker.exe from WSL.
# The JS interop oracles are not installed in the image, so interop tests report as skipped there, never as passed.
#
# Usage: native/verify-musl.sh        Requires: docker (ITNET_DOCKER overrides the command), tar.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Pinned by digest (multi-arch list): Alpine 3.25, .NET SDK 10.0.405, the global.json SDK.
image="${ITNET_MUSL_IMAGE:-mcr.microsoft.com/dotnet/sdk:10.0.405-alpine3.25@sha256:387c6d03fd3d1c40cbed7278696f4d14707462572cced757781090524d007048}"
docker="${ITNET_DOCKER:-docker}"
name="itnet-musl-verify-$$"
trap '"$docker" rm -f "$name" >/dev/null 2>&1 || true' EXIT

"$docker" create --name "$name" -i -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  -e ITNET_VERIFY_TESTS="${ITNET_VERIFY_TESTS:-}" "$image" sh -euc '
    apk add --no-cache bash build-base cmake samurai pkgconf linux-headers perl python3 >/dev/null
    mkdir -p /src && tar -xf - -C /src
    cd /src && find native -name "*.sh" -exec chmod +x {} +
    echo "musl image: $(cat /etc/alpine-release), $(gcc --version | head -1), SDK $(dotnet --version)"
    bash native/verify-unix.sh
  ' >/dev/null

tar -C "$root" --anchored --no-wildcards-match-slash \
  --exclude=./.git --exclude='./*/*/bin' --exclude='./*/*/obj' --exclude='./tests/interop/*/node_modules' \
  --exclude=./native/artifacts --exclude=./TestResults -cf - . | "$docker" start -ai "$name"

rid="$("$docker" run --rm "$image" sh -c 'case "$(uname -m)" in x86_64) echo linux-musl-x64;; aarch64) echo linux-musl-arm64;; *) exit 1;; esac')"
rm -rf "$root/native/artifacts/$rid"; mkdir -p "$root/native/artifacts"
# Streamed as a tar so no host path is passed to docker (Windows docker.exe cannot see WSL paths).
"$docker" cp "$name:/src/native/artifacts/$rid" - | tar -xf - -C "$root/native/artifacts"
ls -l "$root/native/artifacts/$rid"
echo "musl verify passed: $rid"