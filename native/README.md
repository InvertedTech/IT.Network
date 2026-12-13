# Native sources

`native/hyperdht-cpp` is a Git submodule of the InvertedTech fork of
[jjacke13/hyperdht-cpp](https://github.com/jjacke13/hyperdht-cpp), pinned to an exact commit
(docs/01-architecture.md, docs/02-transport.md). Initialize with `git submodule update --init --recursive`.

| Path | Purpose |
|---|---|
| `hyperdht-cpp/` | Pinned fork submodule (with its pinned libudx, libuv, libsodium submodules) |
| `build-linux.sh` | Builds shared libhyperdht plus the pinned shared libuv 1.51.x into an output directory |
| `generate-bindings.sh` | Regenerates `src/IT.HyperDHT.Native/Generated` with ClangSharpPInvokeGenerator; CI diffs the result |
| `abi-probe/` | C program printing `sizeof`/`offsetof`; compared with the generated C# layouts by `AbiLayoutTests` |
| `inspect-linux.sh` | Prints linkage evidence (exports, NEEDED, RUNPATH) |
| `verify-linux.sh` | Build, probe and run native tests with `ITNET_REQUIRE_NATIVE=1` (linux-x64) |

Built assets go to `native/artifacts/<rid>/` (git-ignored) and are copied next to the test assemblies.
Only linux-x64 is built and verified so far. `patches.md` and `UPDATING.md` will be added with the first fork patch.