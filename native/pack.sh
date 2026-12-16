#!/usr/bin/env bash
# Packs every IT.Network library (and its symbol package) into a local feed with the native assets found under
# native/artifacts/<rid>, then validates the feed (native/validate-packages.py). Packages are not published.
#
# Usage: native/pack.sh <feed-dir> <version-suffix> [RID ...]
#   version  $ITNET_VERSION_PREFIX (default 0.0.0) plus -<version-suffix>; an empty suffix packs a stable version.
#   RID ...  the RIDs whose native assets must be packed; the native package must contain exactly these.
#            Defaults to the host RID (native/rid.sh).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
feed="$1"; suffix="$2"; shift 2
rids=("$@")
[ ${#rids[@]} -gt 0 ] || rids=("$("$root/native/rid.sh")")
prefix="${ITNET_VERSION_PREFIX:-0.0.0}"
version="$prefix${suffix:+-$suffix}"

# Native assets for RIDs that were not requested must not leak into the package.
for dir in "$root"/native/artifacts/*/; do
  [ -d "$dir" ] || continue
  rid="$(basename "$dir")"
  case " ${rids[*]} " in *" $rid "*) ;; *) echo "ignoring native/artifacts/$rid (not requested)"; ;; esac
done

projects=(IT.HyperDHT.Native IT.HyperDHT IT.Cryptography IT.Identity IT.Network.Abstractions IT.Network.Security
          IT.Network.Discovery IT.Network.Swarm IT.Network.Multiplexing IT.Network)
mkdir -p "$feed"
for project in "${projects[@]}"; do
  dotnet pack "$root/src/$project" -c Release -p:IsPackable=true -p:VersionPrefix="$prefix" -p:VersionSuffix="$suffix" \
    -p:ItNetPackRids="$(IFS=';'; echo "${rids[*]}")" -o "$feed" --nologo -v:q
done

args=()
for rid in "${rids[@]}"; do args+=(--require-rid "$rid"); done
if commit="$(git -C "$root" rev-parse HEAD 2>/dev/null)"; then args+=(--commit "$commit"); fi
python3 "$root/native/validate-packages.py" "$feed" "$version" "${args[@]}" | tee "$feed/validation.txt"
(cd "$feed" && sha256sum ./*.nupkg ./*.snupkg | sed 's# \./# #' > SHA256SUMS)
echo "packed $version into $feed"
