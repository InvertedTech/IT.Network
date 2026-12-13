# Implementation status

| Phase | State | Evidence |
|---|---|---|
| 1 Native foundation | **Blocked at acceptance gate** — scaffold complete; upstream license/fork approval required | See Phase 1 below; `docs/evidence/phase1-upstream-audit.md` |
| 2–8 | Pending (not started; Phase 1 gate not passed) | None |

## Open gates
- **Phase 1 (blocking): owner approval of hyperdht-cpp LGPL-3.0 redistribution model and creation of the InvertedTech fork.**
- **Phase 1 (blocking): libuv loop ownership/linkage decision (shared libuv vs. fork-exported loop API).**
- Phase 1/2: upstream public-fallback paths break private-network isolation; likely needs a fork patch.
- JS interoperability: upstream targets hyperdht 6.29.1; TeamShare baseline 6.37.0 unverified.
- Reviewed secure protocol and PQC provider selection.
- Canonical key encodings, mnemonic format, root entropy and encrypted file format.
- Rekey thresholds and supported runtime matrix.
- Package names, publishing credentials and original code license (repo currently contains an AGPL-3.0 LICENSE).
- Identity disclosure policy not separately approved; no additional concealment features.

For each phase record date, commit, commands, platform, passed/failed/skipped tests, blockers, decisions requiring approval and next action.

---

## Phase 1: Native foundation

- **Date:** 2026-12-12
- **Base commit:** `8408ea3` (Initial commit); Phase 1 work is in the commits that follow it.
- **Platform:** Windows 10.0.26300 x64 (win-x64), .NET SDK 10.0.402, Node.js 24.21.0, Docker 29.10.1 (linux/amd64). No CMake/Ninja/MSVC/Clang on the host.

### Work completed

| Item | Result |
|---|---|
| Solution scaffold | `IT.Network.slnx` with all 13 projects from docs/01-architecture.md under `src/` and `apps/`, plus `tests/`, `native/`, `.github/workflows/` |
| Shared build settings (proposed conventions) | `global.json` (SDK 10.0.402, latestPatch, Microsoft.Testing.Platform runner); `Directory.Build.props` (net10.0, nullable, warnings as errors, deterministic, lock files, locked restore in CI); `src/Directory.Build.props` (XML docs, `IsAotCompatible`, symbols/SourceLink metadata); `Directory.Packages.props` (central, transitive pinning) |
| Dependency direction | ProjectReferences follow docs/01-architecture.md; enforced by `tests/IT.Network.Architecture.Tests` (allowed edges, acyclic graph, secure layers cannot reach raw HyperDHT transitively) |
| `IT.HyperDHT.Native` | Only the `HyperDhtNativeLibrary` load probe; it reports real failures and throws `HyperDhtNativeUnavailableException`. **No P/Invoke signatures** until they are generated from the pinned header. |
| Other libraries | Empty projects with references only; public APIs will be designed in their phases (no invented contracts) |
| Bootstrap / Relay apps | Print a not-implemented message to stderr and exit 70 (explicit failure) |
| Avalonia harness (Avalonia 12.2.1) | Window shows the runtime RID and the real native load result; raw (classical) and PQC sections are clearly separated; PQC is shown as unavailable |
| CI | `.github/workflows/ci.yml`: `contents: read`, actions pinned by SHA, locked restore, build, test on ubuntu-24.04 x64/arm64, windows-2025, macos-15 arm64; TRX uploaded; native job documented as pending the gate |
| Upstream audit | `docs/evidence/phase1-upstream-audit.md` (license, ABI, threading, libuv hazard, isolation, versions) |
| Binding generator | ClangSharpPInvokeGenerator 23.1.5 (MIT) proposed; a dry run in a Linux container bound all 98 functions; output not committed |

### Decisions taken (proposed conventions, reversible)
- xUnit v3 4.0.4 on Microsoft.Testing.Platform. The first test attempt used VSTest and failed with "Testing with VSTest target is no longer supported by Microsoft.Testing.Platform on .NET 10 SDK"; fixed by opting into MTP in `global.json`.
- Microsoft.Extensions packages are not yet referenced; when needed, pin the 10.0.x line to match net10.0.
- `IsPackable=false` everywhere until package names, ownership and license are approved.
- The headless CLI runner (docs/05-harness.md "suggested") has not been created yet; it will be proposed with Phase 2 harness work.
- Per-layer test projects are added in the phase that implements each layer.

### Commands and results (all executed on win-x64)

| Command | Result |
|---|---|
| `dotnet restore IT.Network.slnx --locked-mode` | Success |
| `dotnet build IT.Network.slnx -c Release --no-restore` | Success, 0 warnings, 0 errors |
| `dotnet test --solution IT.Network.slnx -c Release --no-build --report-xunit-trx --results-directory <dir>` | total 6: **5 passed, 0 failed, 1 skipped** (`Native_library_loads_for_current_runtime`: native asset unavailable for win-x64) |
| `dotnet test --project tests/IT.HyperDHT.Native.Tests -c Release --no-build` with `ITNET_REQUIRE_NATIVE=1` | 1 passed, **1 failed** (expected: no native asset). Shows that gate runs cannot pass without a real native library |
| Mutation: temporarily added `IT.Network.Security -> IT.HyperDHT` | 2 architecture tests failed as expected; change reverted; locked restore still succeeds |
| `dotnet apps/IT.HyperDHT.Bootstrap/bin/Release/net10.0/IT.HyperDHT.Bootstrap.dll`, same for `IT.Network.Relay` | Each prints its not-implemented message, exit code 70 |
| Launch `IT.Network.TestHarness.exe` for 8 s | Running, responding, title "IT.Network Test Harness"; then stopped |

### Not executed (not claimed)
- The CI workflow has not yet run on GitHub; Linux/macOS/ARM64 managed builds are unverified.
- Native AOT publish (requires a platform native linker, which is not installed). Library AOT/trim analyzers ran during the build with 0 warnings — that is analyzer evidence only.
- Native build, in-repo binding generation, drift check, ABI probes, and native load/lifecycle smoke tests on any RID.

### Acceptance gate

| Criterion | State |
|---|---|
| License and redistribution evidence | Evidence gathered (LGPL-3.0 plus Apache-2.0/MIT/ISC dependencies); **Approved by owner on 2026-12-12** (LGPL-3.0, dynamic linking, source/patch publication via fork, bundled notices) |
| Pinned commit | **Blocked** — fork created 2026-12-12 at https://github.com/InvertedTech/hyperdht-cpp (from jjacke13/hyperdht-cpp). License approved; submodule `native/hyperdht-cpp` added 2026-12-12, pinned to `d228d0850da66fcfbd3f8a0a55371b181b7cbd6c` (nested submodules not yet initialized; build is pending decisions 3-5). Candidate: `d228d0850da66fcfbd3f8a0a55371b181b7cbd6c` |
| ABI probes pass | **Not run** — blocked on the pinned native build |
| Generated drift check | **Not run** — blocked on the pinned header |
| Native load and lifecycle smoke tests on claimed RIDs | **Not run / skipped** — no native assets; no RIDs are claimed |

**Gate result: FAILED (blocked).** Phase 2 must not start.

### Decisions requiring owner approval
1. ~~Accept LGPL-3.0 hyperdht-cpp~~ **APPROVED 2026-12-12.** Accept LGPL-3.0 hyperdht-cpp with dynamic linking (a separately replaceable shared library in NuGet `runtimes/<rid>/native`), source/patch publication via the public fork, and bundled notices. Note the iOS static-linking implication for later phases.
2. Create the `InvertedTech/hyperdht-cpp` fork and approve pinning (candidate commit above) as the `native/hyperdht-cpp` submodule.
3. libuv strategy: (a) ship shared libuv 1.51.x alongside libhyperdht, or (b) apply a fork patch that exports loop-management functions from libhyperdht.
4. Approve ClangSharpPInvokeGenerator (MIT) as the binding generator.
5. Native build toolchain for CI per RID (proposal: CMake + Ninja with the upstream-pinned libuv/libsodium submodules; vcpkg on Windows, as upstream documents).

### Next action
The owner reviews `docs/evidence/phase1-upstream-audit.md` and decides items 1–5. After approval: create the fork, add the pinned submodule, build native per RID in CI, commit generated bindings with a drift check, implement safe handles and the loop thread, add ABI probes, and run native load/lifecycle smoke tests with `ITNET_REQUIRE_NATIVE=1`.
