#!/usr/bin/env python3
"""Validate the IT.Network NuGet packages in a feed directory (docs/06-release.md).

Usage: native/validate-packages.py <feed> <version> [--require-rid RID ...] [--commit SHA]

Checks every library package and its symbol package. Each package must contain the readme, the notices, LICENSE.txt, the
assembly and its XML documentation, and a nuspec with the AGPL-3.0-or-later license expression, the copyright line and
InvertedTech.* dependencies at the same version (package IDs are InvertedTech.*, assemblies IT.*). When --commit is given, the
nuspec repository commit must match it. The native package must also carry the full license texts and every required
RID's native assets, and no native assets for RIDs that were not required. Exits non-zero on the first set of failures.
"""
import argparse
import hashlib
import pathlib
import sys
import xml.etree.ElementTree as ET
import zipfile

# Project and assembly names; the package IDs are PACKAGE_PREFIX + the name without "IT." (owner decision, 8.7).
PACKAGE_PREFIX = "InvertedTech."
PACKAGES = [
    "IT.HyperDHT.Native", "IT.HyperDHT", "IT.Cryptography", "IT.Identity", "IT.Network.Abstractions",
    "IT.Network.Security", "IT.Network.Discovery", "IT.Network.Swarm", "IT.Network.Multiplexing", "IT.Network",
]
NATIVE_FILES = {
    "win": ["hyperdht.dll", "uv.dll"],
    "linux": ["libhyperdht.so", "libuv.so.1"],
    "osx": ["libhyperdht.dylib", "libuv.1.dylib"],
}
LICENSE_EXPRESSION = "AGPL-3.0-or-later"
COPYRIGHT = "Copyright (c) 2026 InvertedTech"
LICENSES = [
    "hyperdht-cpp-LGPL-3.0.txt", "GPL-3.0.txt", "libudx-Apache-2.0.txt", "libudx-NOTICE.txt", "libsodium-ISC.txt",
    "libuv-MIT.txt", "libuv-LICENSE-extra.txt",
]


def native_files(rid):
    return NATIVE_FILES[rid.split("-")[0]]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("feed", type=pathlib.Path)
    parser.add_argument("version")
    parser.add_argument("--require-rid", action="append", default=[])
    parser.add_argument("--commit")
    args = parser.parse_args()
    errors = []

    for package in PACKAGES:
        package_id = PACKAGE_PREFIX + package[3:]
        path = args.feed / f"{package_id}.{args.version}.nupkg"
        symbols = args.feed / f"{package_id}.{args.version}.snupkg"
        if not path.is_file():
            errors.append(f"missing package {path.name}")
            continue
        if not symbols.is_file():
            errors.append(f"missing symbol package {symbols.name}")
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            for required in ["README.md", "THIRD-PARTY-NOTICES.md", "LICENSE.txt", f"lib/net10.0/{package}.dll",
                             f"lib/net10.0/{package}.xml"]:
                if required not in names:
                    errors.append(f"{path.name}: missing {required}")
            nuspec_name = next((n for n in names if n.endswith(".nuspec") and "/" not in n), None)
            if nuspec_name is None:
                errors.append(f"{path.name}: missing nuspec")
                continue
            root = ET.fromstring(archive.read(nuspec_name))
            ns = {"n": root.tag[1:].split("}")[0]} if root.tag.startswith("{") else {"n": ""}
            metadata = root.find("n:metadata", ns)
            if metadata.findtext("n:id", namespaces=ns) != package_id:
                errors.append(f"{path.name}: nuspec id is not {package_id}")
            if metadata.findtext("n:version", namespaces=ns) != args.version:
                errors.append(f"{path.name}: nuspec version mismatch")
            if not metadata.findtext("n:readme", namespaces=ns):
                errors.append(f"{path.name}: nuspec has no readme")
            license_element = metadata.find("n:license", ns)
            if license_element is None or license_element.get("type") != "expression" or license_element.text != LICENSE_EXPRESSION:
                errors.append(f"{path.name}: nuspec license is not the expression {LICENSE_EXPRESSION}")
            if metadata.findtext("n:copyright", namespaces=ns) != COPYRIGHT:
                errors.append(f"{path.name}: nuspec copyright missing or wrong")
            repository = metadata.find("n:repository", ns)
            if repository is None or repository.get("url") != "https://github.com/InvertedTech/IT.Network":
                errors.append(f"{path.name}: nuspec repository url missing or wrong")
            elif args.commit and repository.get("commit") != args.commit:
                errors.append(f"{path.name}: nuspec repository commit {repository.get('commit')} != {args.commit}")
            for dependency in root.iter():
                if dependency.tag.endswith("dependency") and dependency.get("id", "").startswith("IT."):
                    errors.append(f"{path.name}: dependency {dependency.get('id')} uses a project name, not a package ID")
                elif dependency.tag.endswith("dependency") and dependency.get("id", "").startswith(PACKAGE_PREFIX):
                    if dependency.get("version") != args.version:
                        errors.append(f"{path.name}: dependency {dependency.get('id')} {dependency.get('version')}")
            if package == "IT.HyperDHT.Native":
                for license_file in LICENSES:
                    if f"licenses/{license_file}" not in names:
                        errors.append(f"{path.name}: missing licenses/{license_file}")
                packed = sorted(n for n in names if n.startswith("runtimes/"))
                print("native assets:", ", ".join(packed) or "(none)")
                expected = {f"runtimes/{rid}/native/{f}" for rid in args.require_rid for f in native_files(rid)}
                for missing in sorted(expected - set(packed)):
                    errors.append(f"{path.name}: missing {missing}")
                for extra in sorted(set(packed) - expected):
                    errors.append(f"{path.name}: unverified native asset {extra}")

    if errors:
        print("package validation FAILED:", *errors, sep="\n  ", file=sys.stderr)
        return 1
    for path in sorted(args.feed.glob("*.*nupkg")):
        print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
    print(f"package validation passed: {len(PACKAGES)} packages, RIDs {', '.join(args.require_rid) or '(none)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
