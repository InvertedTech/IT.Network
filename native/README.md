# Native sources

`native/hyperdht-cpp` will be a Git submodule pointing at the InvertedTech fork of
[jjacke13/hyperdht-cpp](https://github.com/jjacke13/hyperdht-cpp), pinned to an exact commit
(docs/01-architecture.md, docs/02-transport.md).

**Not yet added.** Phase 1 requires owner approval of the upstream license (LGPL-3.0) and
redistribution model before forking or pinning. See `docs/evidence/phase1-upstream-audit.md` and
`docs/STATUS.md`.

Once approved, this directory will contain:

| Path | Purpose |
|---|---|
| `hyperdht-cpp/` | Pinned fork submodule (with its pinned libudx, libuv, libsodium submodules) |
| `patches.md` | Every fork patch relative to upstream, with rationale |
| `UPDATING.md` | Upstream update process and required re-verification |
| `abi-probe/` | Native probe printing `sizeof`/`offsetof`/alignment for ABI verification |
| build scripts | Per-RID native build used by CI |

Generated C# bindings will be committed under `src/IT.HyperDHT.Native` and regenerated in CI to
detect drift.
