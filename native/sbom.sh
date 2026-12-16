#!/usr/bin/env bash
# Writes a CycloneDX 1.7 SBOM (JSON) for the IT.Network packages to <out>/IT.Network.<version>.cdx.json: the NuGet
# dependency graph from the CycloneDX .NET tool (pinned below, installed into a private tool path) plus the native
# components bundled in IT.HyperDHT.Native, with their pinned commits read from the checked-out submodules.
#
# Usage: native/sbom.sh <out-dir> <version>
# Requires: dotnet, network access to nuget.org (tool install), git, python3 and a recursive submodule checkout.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$1"; version="$2"
mkdir -p "$out"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

# Not in dotnet-tools.json: restoring it together with ClangSharpPInvokeGenerator failed once on a cold CI cache.
dotnet tool install CycloneDX --version 6.3.2 --tool-path "$work/tools" >/dev/null
(cd "$root" && "$work/tools/dotnet-CycloneDX" src/IT.Network/IT.Network.csproj --recursive --include-project-references \
  --exclude-filter Microsoft.NET.ILLink.Tasks --output "$work" --filename bom.json --output-format Json \
  --set-name IT.Network --set-version "$version" --set-type Library --disable-hash-computation >/dev/null)

hd="$root/native/hyperdht-cpp"
python3 - "$work/bom.json" "$out/IT.Network.$version.cdx.json" "$version" \
  "$(git -C "$hd" rev-parse HEAD)" "$(git -C "$hd/deps/libudx" rev-parse HEAD)" \
  "$(git -C "$hd/deps/libsodium" rev-parse HEAD)" "$(git -C "$hd/deps/libuv" rev-parse HEAD)" \
  "$(git -C "$root" rev-parse HEAD)" <<'PY'
import json, sys
src, dst, version, hyperdht, libudx, libsodium, libuv, commit = sys.argv[1:]
bom = json.load(open(src, encoding="utf-8"))
for component in bom.get("components", []):
    if component["name"].startswith("IT."):
        component["version"] = version
        component["purl"] = f"pkg:nuget/{component['name']}@{version}"
        component["bom-ref"] = component["purl"]
native = [
    ("hyperdht-cpp", hyperdht, "LGPL-3.0-only", "pkg:github/InvertedTech/hyperdht-cpp@" + hyperdht),
    ("libudx", libudx, "Apache-2.0", "pkg:github/holepunchto/libudx@" + libudx),
    ("libsodium", libsodium, "ISC", "pkg:github/jedisct1/libsodium@" + libsodium),
    ("libuv", libuv, "MIT", "pkg:github/libuv/libuv@" + libuv),
]
for name, rev, license_id, purl in native:
    bom.setdefault("components", []).append({
        "type": "library", "bom-ref": purl, "name": name, "version": rev, "purl": purl,
        "licenses": [{"license": {"id": license_id}}],
        "description": "Native component bundled in IT.HyperDHT.Native (THIRD-PARTY-NOTICES.md)",
    })
root_component = bom["metadata"]["component"]
root_component["purl"] = f"pkg:nuget/{root_component['name']}@{version}"
root_component["bom-ref"] = root_component["purl"]
bom["metadata"].setdefault("properties", []).append({"name": "it.network:repository-commit", "value": commit})
# Re-point dependency references that used the project versions at the package versions.
refs = {c["name"]: c["bom-ref"] for c in bom["components"] + [root_component] if "bom-ref" in c}
def fix(ref):
    name = ref.split("@")[0].split("/")[-1]
    return refs.get(name, ref) if name.startswith("IT.") else ref
for dep in bom.get("dependencies", []):
    dep["ref"] = fix(dep["ref"])
    dep["dependsOn"] = [fix(r) for r in dep.get("dependsOn", [])]
native_ref = refs.get("IT.HyperDHT.Native")
if native_ref:
    entry = next((d for d in bom.setdefault("dependencies", []) if d["ref"] == native_ref), None)
    if entry is None:
        entry = {"ref": native_ref, "dependsOn": []}
        bom["dependencies"].append(entry)
    entry["dependsOn"] += [purl for _, _, _, purl in native]
json.dump(bom, open(dst, "w", encoding="utf-8"), indent=2)
print(f"SBOM: {dst} ({len(bom['components'])} components)")
PY
