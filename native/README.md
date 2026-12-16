# Native sources

`native/hyperdht-cpp` is a Git submodule of the InvertedTech fork of
[jjacke13/hyperdht-cpp](https://github.com/jjacke13/hyperdht-cpp), pinned to an exact commit
(docs/01-architecture.md, docs/02-transport.md). Initialize with `git submodule update --init --recursive`.

| Path | Purpose |
|---|---|
| `hyperdht-cpp/` | Pinned fork submodule (with its pinned libudx, libuv, libsodium submodules) |
| `build-windows.ps1` | win-x64 and win-arm64 (host architecture): pinned vcpkg (`vcpkg/`) for shared libuv and static libsodium, clang-cl build of `hyperdht.dll`, linkage checks; `-Verify` runs the ABI probe and native tests |
| `build-linux.sh` | Builds shared libhyperdht plus the pinned shared libuv 1.51.x into an output directory (glibc and musl) |
| `build-macos.sh` | The same for osx-x64 and osx-arm64 (`@rpath` install names; libhyperdht's rpath is `@loader_path`) |
| `rid.sh` | Prints the host RID (linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, osx-x64, osx-arm64) |
| `generate-bindings.sh` | Regenerates `src/IT.HyperDHT.Native/Generated` with ClangSharpPInvokeGenerator: all of `hyperdht.h`, plus an allowlist of libuv functions from the pinned `uv.h` (loop, async, close, error strings) used by the loop thread; CI diffs the result |
| `abi-probe/` | C program printing `sizeof`/`offsetof`; compared with the generated C# layouts by `AbiLayoutTests` |
| `inspect-linux.sh` | Prints linkage evidence (exports, NEEDED, RUNPATH) |
| `verify-linux.sh` | Build, probe and run native tests with `ITNET_REQUIRE_NATIVE=1` (linux-x64) |
| `verify-unix.sh` | The same for the host RID (linux-arm64, macOS) |
| `verify-musl.sh` | The same inside the pinned Alpine SDK container (linux-musl-x64, linux-musl-arm64) |
| `isolation-test.sh` | strace check that the native tests only use loopback |
| `docker-bootstrap-test.sh`, `docker-relay-test.sh` | Container tests of the bootstrap and relay services |
| `pack.sh` | Packs all ten packages (plus symbols) into a local feed with exactly the given RIDs' native assets, validates them and writes `SHA256SUMS` |
| `validate-packages.py` | Package validator: layout, README, notices, native licenses, nuspec metadata (repository commit, dependency versions) and the exact RID set |
| `sbom.sh` | CycloneDX SBOM: NuGet graph from the pinned `dotnet-CycloneDX` plus the bundled native components at their submodule commits |
| `scan-native.py` | Hardening scan of shipped binaries (ELF full RELRO, NX stack, no W+X, `$ORIGIN` only; PE ASLR/DEP/high-entropy; Mach-O no W+X, relative rpaths); fails on policy violations |
| `consumer-test.sh` | Restores, runs and publishes `tests/consumer` from a local feed in a clean pinned SDK container (Linux), or on the host (macOS, package layout only) |
| `consumer-test.ps1` | The same on the Windows host (package layout only; the runner has the MSVC runtime) |

Built assets go to `native/artifacts/<rid>/` (git-ignored) and are copied next to the test assemblies.
CI builds and verifies win-x64, win-arm64, linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, osx-x64 and
osx-arm64; a package contains only the RIDs whose native job succeeded in that build (macOS and win-arm64 are
non-blocking, docs/STATUS.md). Android and iOS are not supported. Fork changes relative to upstream are listed
in [`patches.md`](patches.md); the procedure for moving the pin is in [`UPDATING.md`](UPDATING.md).