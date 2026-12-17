# Platform support matrix

The target framework is `net10.0` (SDK pinned in `global.json`). Native assets come from the hyperdht-cpp fork (`native/hyperdht-cpp`, LGPL-3.0) and ship in the `InvertedTech.HyperDHT.Native` package. Evidence for every row is in `docs/STATUS.md` (Phase 1 CI, Phase 8.1, 8.2 and 8.5).

This matrix describes development builds, not a supported release.

## Runtime identifiers

| RID | CI runner | Native build and full native test suite | Clean-consumer package test | Native AOT smoke | CI level |
|---|---|---|---|---|---|
| `linux-x64` | ubuntu-24.04 | Yes, plus JS interop and the bench quick run | Yes (pinned SDK container) | Yes | Blocking |
| `linux-arm64` | ubuntu-24.04-arm | Yes, plus JS interop | Yes (pinned SDK container) | Yes | Blocking |
| `linux-musl-x64` | ubuntu-24.04 (pinned Alpine SDK container) | Yes; JS interop tests skipped (no Node.js in the container) | Yes (pinned Alpine container) | No | Blocking |
| `linux-musl-arm64` | ubuntu-24.04-arm (pinned Alpine SDK container) | Yes; JS interop tests skipped | Yes (pinned Alpine container) | No | Blocking |
| `win-x64` | windows-2025 | Yes | Yes (host) | Yes | Blocking |
| `win-arm64` | windows-11-arm | Yes | Yes (host) | No | Non-blocking |
| `osx-arm64` | macos-15 | Yes | Yes (host) | Yes | Non-blocking |
| `osx-x64` | macos-15-intel | Yes | Yes (host) | No | Non-blocking |

The latest full proof is CI run 49731365612 (commit ff5caab): every job in this table passed, including the consumer test on all eight RIDs.

Blocking means the package job refuses to build a feed without that RID. A non-blocking RID only goes into the feed when its native job succeeds. macOS and win-arm64 are non-blocking because of hosted-runner capacity, not because of known defects.

On macOS, the `dotnet-platform` cryptography provider cases are skipped because .NET has no platform ML-DSA, ML-KEM or X25519 there. The bundled provider is tested instead.

## Minimum runtime requirements of the native assets

These values were measured from the CI-built binaries (symbol versions, PE imports, Mach-O `LC_BUILD_VERSION`).

| Platform | Requirement | Notes |
|---|---|---|
| glibc Linux (x64, arm64) | glibc 2.38, libstdc++ with GLIBCXX_3.4.31 and CXXABI_1.3.9, libgcc_s | Built on Ubuntu 24.04, so for example Ubuntu 24.04+ and Debian 13+ work. Ubuntu 22.04, Debian 12, RHEL 9 (and rebuilds) and Amazon Linux 2023 are **not** supported by these binaries; loading fails with `GLIBC_2.38 not found`. This baseline was accepted by the owner for 1.0 (2026-12-17). The official .NET 10 container images work. |
| musl Linux (x64, arm64) | libstdc++ and libgcc from the Alpine release used by the pinned SDK container | Tested only in that container. |
| Windows (x64, arm64) | Microsoft Visual C++ 2015-2022 runtime (`VCRUNTIME140.dll`, `MSVCP140.dll`, plus `VCRUNTIME140_1.dll` on x64) and the Universal CRT | A prerequisite, not bundled (owner decision, 2026-12-17). Install the Visual C++ 2015-2022 Redistributable ([x64](https://aka.ms/vs/17/release/vc_redist.x64.exe), [arm64](https://aka.ms/vs/17/release/vc_redist.arm64.exe)); Windows Update services it. Windows containers (nanoserver, Server Core) usually lack it. If it is missing, the load failure (`HyperDhtNativeUnavailableException`, `HyperDhtNativeLibrary.TryLoad`) names the missing DLLs and the download. |
| macOS (arm64, x64) | macOS 13.0 (`MACOSX_DEPLOYMENT_TARGET` in `native/build-macos.sh`) | The libraries only have ad hoc signatures. |

libsodium is statically linked. `libuv` and `libhyperdht` are shared libraries, so the LGPL component can be replaced (see `THIRD-PARTY-NOTICES.md`).

## Hardening

`native/scan-native.py` checks every packaged native asset in the CI `package` job. Linux assets have full RELRO (RELRO plus BIND_NOW), a non-executable stack, no writable and executable segment and no TEXTREL. Windows DLLs have ASLR, DEP and high-entropy VA, but no CFG and no Authenticode signature (both open). See `docs/evidence/phase8-security-regression.md`.

## Not supported

| Platform | Status |
|---|---|
| Android, iOS, Mac Catalyst | Out of scope for 1.0 (owner decision, 2026-12-17). Not built or tested. iOS would need static linking, which the LGPL notice does not cover. |
| 32-bit (`win-x86`, `linux-arm`, `linux-x86`) | Not built. |
| Browser / WASM | Not possible: HyperDHT needs UDP sockets. |
| FreeBSD and other Unix | Not built. |
| .NET versions before 10 | Not targeted. |

On an unsupported RID, `HyperDhtNativeLibrary.TryLoad()` reports the failure (`IsLoaded == false` with a reason), and `HyperDhtNativeLibrary.EnsureLoaded()` (used before native operations) throws `HyperDhtNativeUnavailableException` instead of simulating success.
