# Phase 1 evidence: upstream hyperdht-cpp audit

Audit date: 2026-12-12. Read-only clone in a temporary directory; nothing from upstream is committed
to this repository. This is evidence for owner review, not legal advice or approval.

## Repository

| Item | Finding |
|---|---|
| Repository | https://github.com/jjacke13/hyperdht-cpp (not a fork, not archived, created 2026-04-19, 9 stars) |
| Audited commit | `d228d0850da66fcfbd3f8a0a55371b181b7cbd6c` (main, 2026-12-08 "Merge the double-random NAT relay retry fix") |
| Activity | Active; last push 2026-12-08 |
| Library version | CMake `project(... VERSION 0.6.0)` |
| InvertedTech fork | Does not exist (`gh repo view InvertedTech/hyperdht-cpp` → not found) |

## Licenses (from LICENSE files at the audited commit)

| Component | Pinned as | License |
|---|---|---|
| hyperdht-cpp | — | **LGPL-3.0** ("library changes must be shared; downstream apps can use any license") |
| libudx | submodule `759bf764…` | Apache-2.0 |
| libuv | submodule `5152db2c…` | MIT (plus CC-BY-4.0 for docs) |
| libsodium | submodule `77e1ce5d…` | ISC |
| IT.Network (this repo) | LICENSE file | AGPL-3.0 present; original-code license is still an owner-approval gate (docs/06-release.md) |

### Redistribution implications requiring owner decision

1. LGPL-3.0 §4 requires that recipients of a combined work can replace/relink the library and that
   source for the library (including our fork patches) is provided. Shipping `libhyperdht` as a
   **separately replaceable shared library** inside NuGet `runtimes/<rid>/native` is the conventional
   compliant model; this needs owner/legal confirmation.
2. **iOS (later phase)** typically requires static linking; LGPL-3.0 static linking requires providing
   relinkable object files. This may be incompatible with the desired mobile distribution and must be
   decided before Phase 8.
3. Generated C# bindings are derived from the LGPL header (`hyperdht.h`); LGPL-3.0 §3 covers use of
   header material, but the binding license/notice treatment should be confirmed.
4. NuGet packages must carry LGPL-3.0, Apache-2.0 (with NOTICE handling), MIT and ISC notices.

## C ABI

- Single public C header `include/hyperdht/hyperdht.h` (1233 lines): **98 exported `hyperdht_*`
  functions**, opaque handles (`hyperdht_t`, `hyperdht_server_t`, `hyperdht_query_t`,
  `hyperdht_stream_t`, …), callback + `void* userdata` async pattern, `HYPERDHT_API` export macro.
- **Threading:** every function must be called on the thread running the caller-owned libuv
  `uv_loop_t`; no exceptions (including `hyperdht_firewall_done`). Managed code therefore needs a
  dedicated loop thread with marshalling (e.g. `uv_async_send`).
- **libuv ABI hazard (blocking design decision):** `hyperdht_create` takes a caller-owned
  `uv_loop_t*`, but the header exposes no loop management. The Python wrapper loads a separate system
  libuv to call `uv_loop_init`/`uv_run`. Upstream CMake links libuv statically on Windows (vcpkg
  static-md) and Android, and via pkg-config (usually shared) on POSIX. Two libuv copies sharing one
  loop is unsafe. Options: (a) ship libuv as a shared library next to libhyperdht on every RID, or
  (b) add a small exported loop-management C API in the fork (a documented patch). Needs approval.
- **Isolation:** the header documents that with `use_public_bootstrap = 0` "some later queries and
  NAT sampling have public fallback paths independent of this flag". This conflicts with the
  docs/02-transport.md private-network requirement ("prevent unintended public bootstrap/fallback")
  and likely requires a fork patch plus an isolation test.
- Upstream VERSIONS.md says blind-relay is "reference only — not implemented in C++", while the
  README and recent commits reference blind-relay paths; relay support must be verified, not assumed.

## Protocol compatibility baseline

- Upstream claims wire compatibility with JS **`hyperdht@6.29.1`** (dht-rpc 6.26.3, secret-stream
  6.9.1, protomux 3.10.1, udx-native 1.19.2).
- docs/02-transport.md cites TeamShare's baseline as **HyperDHT 6.37.0**. Compatibility with 6.37.0
  is **unverified**; Phase 2 interop tests must pin and test both.
- Upstream requires libuv 1.51.x (1.52.0–1.52.1 UDP regression) and libsodium ≥ 1.0.18
  (submodules pin libsodium; README says 1.0.22, VERSIONS.md says 1.0.20 — inconsistent).

## Binding generator feasibility (dry run, output discarded)

- Tool: ClangSharpPInvokeGenerator 23.1.5 (dotnet/ClangSharp, MIT license).
- Windows host: failed — no Clang resource directory (`stddef.h` not found); no LLVM/MSVC installed.
- Linux container `mcr.microsoft.com/dotnet/sdk:10.0` with Ubuntu clang 18.1.3:
  ```
  ClangSharpPInvokeGenerator -f hyperdht.h -x c -n IT.HyperDHT.Native.Interop -l hyperdht \
    -m HyperDhtNative -o gen -c file=multi codegen=latest --traverse hyperdht.h \
    --target x86_64-pc-linux-gnu -rd "$(clang -print-resource-dir)"
  ```
  Result: 12 files; all 98 functions bound with blittable signatures; callbacks as
  `delegate* unmanaged[Cdecl]<...>`; fixed arrays as `[InlineArray]` (Native AOT friendly).
  `-D HYPERDHT_SHARED` was mis-forwarded by the tool ("macro name must be an identifier") and was
  dropped; `HYPERDHT_API` expands to nothing, which does not affect signatures.
- Not yet verified: per-RID struct layout (needs native ABI probes), Windows/macOS targets, header
  `const`/ownership annotations for every buffer.

## Build feasibility on the audit host

Windows 10.0.26300 x64: .NET SDK 10.0.402, Node.js 24.21.0, Docker 29.10.1 (linux/amd64), WSL
Ubuntu. No CMake, Ninja, MSVC or Clang installed, so no native build was attempted. Upstream supports
Nix, vcpkg (Windows) and Docker builds.
