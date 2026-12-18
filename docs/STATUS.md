# Implementation status

| Phase | State | Evidence |
|---|---|---|
| 1 Native foundation | **Gate passed** (linux-x64, win-x64; CI run 49078640539) | See Phase 1 below; `docs/evidence/phase1-upstream-audit.md` |
| 2 Raw HyperDHT transport | **Gate passed** (owner acceptance 2026-12-14) | See Phase 2 gate assessment below |
| 3 Cryptography and identity | **Gate passed** (2026-12-15; increments 1–7 including BIP-39 recovery; linux-x64 AOT verified) | See Phase 3 gate assessment below |
| 4 Secure sessions | **Gate passed** (2026-12-14): protocol selected (owner 2026-12-14): TLS 1.3 via BouncyCastle, `SecP384r1MLKEM1024`, mutual ML-DSA-87, two-tier rekey. Increments 1–2 implemented (BC provider, KeyUpdate rekey, admission limits, OpenSSL interop, BC review, harness). Owner-approved deferrals: tier-2 rekey (to migration/resumption) and delegation exchange | See Phase 4 below; `docs/evidence/phase4-protocol-selection.md` |
| 5 Discovery and swarms | **Gate passed** (2026-12-14, owner decisions; CI run 49421335577): signed contact records, topic derivation v1, resolvers, PQC-only `PeerSwarm`, HyperDHT transport adapter, Hyperswarm 4.17.2 raw interop, harness | See Phase 5 below; `docs/evidence/phase5-topic-vectors.md` |
| 6 Multiplexing | **Gate passed** (2026-12-15, owner decisions; CI run 49656436191): Protomux 3.13.1-compatible framing and control messages with pinned raw fixture and live JS interop; channels, typed messages, negotiation, flow-controlled streams, RPC and contact-record serving over PQC sessions; harness. Framing (with a session format byte), negotiation, stream, RPC and contact-record v1 frozen; defaults approved | See Phase 6 below |
| 7 Adaptive connectivity | **Gate passed** (2026-12-15, owner decisions; CI run 49689262441): direct, dedicated-relay and opt-in volunteer paths over the native blind relay; PSK resumption (`psk_dhe_ke`) and recovery of all channels; live migration on direct upgrade; relay service and container; harness. Ticket v1 and recovery v2 frozen; .NET fallback relay deferred; Phase 7 defaults confirmed | See Phase 7 below |
| 8 Production readiness | **Waiting on release approval**: 8.1-8.6 implemented and CI-proven (run 49731365612, all 25 jobs). 8.8 assurance (sanitizers, fuzzing, Windows CFG) CI-proven (run 50184826698, all 28 jobs). License (AGPL-3.0-or-later) and package IDs (`InvertedTech.*`, NuGet.org organization InvertedTech) decided. Mobile out of scope for 1.0 (owner). VC++ runtime is a documented prerequisite (owner). glibc 2.38 baseline accepted (owner). Versioning: one shared version (owner). Pre-1.0 assurance: fuzzing, sanitizers and Windows CFG required, signing and external review not (owner). All 8.7 decisions made. Gate not passed: release approval (`ITNET_RELEASE_APPROVED`, owner) and the first development release | See Phase 8 below |

## Open gates
- Phase 2 gate passed; CGNAT, cellular and symmetric NAT evidence remain pending opt-in tests. win-x64 clean-machine load is deferred to release packaging (owner decision 2026-12-13).
- PQC provider strategy: option A (platform first, BouncyCastle fallback) applied as an assumption pending owner confirmation. See Phase 3.
- Secure protocol selected (owner 2026-12-14; see Phase 4).
- Carried forward from Phase 4 (owner decisions 2026-12-14): tier-2 rekey, a fresh full hybrid handshake spliced under one logical stream, goes to the migration/resumption phase. Delegation exchange in secure sessions is deferred until the delegation format is frozen.
- Canonical key encodings, root entropy and encrypted file format: v1 frozen (owner 2026-12-13); mnemonic is BIP-39, 24 words (implemented). An independent security review remains a release gate.
- Supported runtime matrix. (Rekey thresholds accepted 2026-12-14: KeyUpdate after 15 minutes or 1 GiB.)
- Package names, publishing credentials and original code license (repo currently contains an AGPL-3.0 LICENSE).
- Identity disclosure policy not separately approved; no additional concealment features.
- Backlog (owner 2026-12-15): .NET fallback relay (decision 1 revised; see Phase 7 gate assessment).
- Carried forward from Phase 5 (owner decisions 2026-12-14): LAN multicast (mDNS) discovery is a later item; serving signed contact records over the network moves to Phase 6 (multiplexed sessions, now implemented); the TLS 1.3 transient responder admission is accepted, and the Phase 6 mux read loop must read every session so rejected sessions close promptly (implemented and tested, see Phase 6).
- Phase 6 owner decisions (2026-12-15, see Phase 6): wire formats frozen with a one-byte session format version, defaults approved (receive buffer 256 KiB, 64 remote channels), plain-channel overflow closes only that channel, `SwarmPeer.Session` approved.
- Phase 7 owner decisions (2026-12-15, see Phase 7): native blind relay (the .NET fallback relay was deferred to the backlog by the owner on 2026-12-15), open relays with limits, opt-in volunteer relays announced on a DHT topic, TLS 1.3 PSK resumption (`psk_dhe_ke`) subject to a BouncyCastle feasibility spike, automatic recovery of all channels. PSK ticket format v1 and recovery (channel sequencing) format v2 frozen (owner 2026-12-15). Every Phase 7 assumption confirmed (owner 2026-12-15); gate passed.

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
| CI run 49219290048 (`4981820`, includes `de9122a`; the de9122a run was cancelled by the push), all 6 jobs | ubuntu-24.04 x64/arm64, macos-15, windows-2025, native linux-x64/win-x64 | **Passed** |
| Launch `IT.Network.TestHarness.exe` for 8 s | Running, responding, title "IT.Network Test Harness"; then stopped |

### Not executed (not claimed)
- The CI workflow has not yet run on GitHub; Linux/macOS/ARM64 managed builds are unverified.
- Native AOT publish (requires a platform native linker, which is not installed). Library AOT/trim analyzers ran during the build with 0 warnings — that is analyzer evidence only.
- Native build, in-repo binding generation, drift check, ABI probes, and native load/lifecycle smoke tests on any RID.

### Owner decisions (all approved 2026-12-12)
1. LGPL-3.0 hyperdht-cpp, dynamic linking, source/patch publication via fork, bundled notices.
2. Fork `InvertedTech/hyperdht-cpp` created; submodule `native/hyperdht-cpp` pinned to `d228d0850da66fcfbd3f8a0a55371b181b7cbd6c`.
3. libuv: option (a) — shared libuv 1.51.x shipped next to libhyperdht (no fork patch).
4. ClangSharpPInvokeGenerator 23.1.5 (MIT), pinned in `dotnet-tools.json`.
5. CMake + Ninja per RID with pinned libuv submodule; vcpkg on Windows. Start with win-x64 and linux-x64 only.
6. libsodium: link the pinned submodule (1.0.22) **statically** into libhyperdht, symbols hidden (`-Wl,--exclude-libs,ALL`).
7. Windows dependencies via vcpkg pinned to `d07e37a8b507a250a09696253b41e1a82df0240e` with overrides libuv 1.51.0 (shared) and libsodium 1.0.22 (static), custom triplet `x64-windows-itnet` (dynamic CRT, release only).
8. Windows compiler: clang-cl (libudx uses GNU `?:`; no source patch). `-Wno-error=incompatible-pointer-types` for C only, matching MSVC's warning level for libudx's Winsock `setsockopt` casts.
9. Isolation fix is tracked as Phase 2 work (user decision).
10. libuv bindings are generated by ClangSharp from the pinned `uv.h` with a function allowlist (user decision), not hand-written. Opaque `uv_handle_s`/`uv_async_s` sizes come from `uv_handle_size` at runtime.

### Safe handles and loop thread (executed)
- `UvLoopThread` (internal): one dedicated thread per loop; bounded work channel (default 1024, waits when full); wake-up via `uv_async_send` (the only thread-safe libuv call, guarded against a closed handle); cancellation honoured only before execution; stop fails queued work with `ObjectDisposedException`; teardown frees native objects after `uv_run` drains, then `uv_loop_close`.
- `HyperDhtHandle` (`SafeHandle`, releases with `hyperdht_free`) and `HyperDhtInstance` (`IAsyncDisposable`): create with `use_public_bootstrap = 0`; `hyperdht_destroy` → close callback → loop stop → drain → `hyperdht_free` (upstream contract: never free inside the callback). Native failures surface as `HyperDhtNativeException` (operation, error code, libuv name/message).
- Generator fixes: ClangSharp has no `--target` option, and the previous script passed the triple to `--traverse`; now `-a --target=x86_64-pc-linux-gnu` comes first. The regenerated hyperdht bindings are byte-identical. `uv.h`'s `UV_EXTERN` attribute caused a ClangSharp warning (exit 1); it is defined empty for generation.
- Lifecycle smoke test fix: it never called `hyperdht_free` after destroy (a leak); it now does, after `uv_run` drains.
- New tests: 6 `UvLoopThreadTests` (affinity, exception isolation, cancellation, backpressure, stop semantics, loop-only members), 5 `HyperDhtInstanceTests` (lifecycle, idempotent dispose, 5 cycles, 8 threads × 200 calls racing dispose, dispose from loop thread, pre-cancelled create), libuv version check.
- A code-review agent pass reported no significant issues.

### Native work executed (linux-x64 only, WSL Ubuntu, gcc 15.2, cmake 4.2.3)
| Check | Result |
|---|---|
| `native/build-linux.sh` (libuv built from pinned submodule, `libuv 1.51.0`; libhyperdht shared, Release) | Success |
| Linkage (`native/inspect-linux.sh`) | 98 `hyperdht_*` exports; 0 `uv_*` and 0 `sodium_*`/`crypto_*` exports; no libsodium in NEEDED (static); NEEDED `libuv.so.1` resolved via RUNPATH `$ORIGIN` to the shipped copy |
| Bindings generated into `src/IT.HyperDHT.Native/Generated` (all 98 functions) | Success; solution builds Release with 0 warnings/errors on win-x64 |
| ABI probe (`native/abi-probe`) vs generated C# layouts, `AbiLayoutTests` | **Passed** on linux-x64 (sizes and field offsets of 4 structs) |
| Lifecycle smoke (`NativeLifecycleSmokeTests`: create on caller-owned loop, destroy, close callback, `uv_loop_close`) | **Passed** on linux-x64 |
| `native/verify-linux.sh` with `ITNET_REQUIRE_NATIVE=1` | total 4: 4 passed, 0 failed, 0 skipped |
| `native/verify-linux.sh` after safe handles/loop thread | **total 16: 16 passed, 0 failed, 0 skipped**; repeated 10 consecutive runs, all 16/16 |
| Windows workstation (no native assets) `dotnet test` native tests | total 16: 2 passed, 14 skipped (expected; native evidence comes from CI) |

### CI
- First push (run 49069674896) **failed**: (1) managed jobs: `rollForward: latestPatch` let CI pick a newer SDK whose implicit `Microsoft.NET.ILLink.Tasks` (10.0.16) mismatched lock files (10.0.13); fixed by pinning the SDK exactly (`rollForward: disable`). (2) native job: scripts lacked the executable bit; fixed.
- Run 49069674896 follow-up 49070066379: managed jobs all passed; native drift check flagged only the hand-written `Generated/.editorconfig` (generated code identical); excluded from the diff.
- **Run 49070220531: all 5 jobs passed.** Managed build/test on ubuntu-24.04, ubuntu-24.04-arm, windows-2025, macos-15 (native tests skip there; no RID claimed). `native-linux-x64`: drift check clean; `libuv 1.51.0, libsodium 1.0.22 (static)`; `ITNET_REQUIRE_NATIVE=1` total 4, 4 passed, 0 skipped; 98 `hyperdht_*`, 0 `uv_*`, 0 `sodium_*` exports.
- Runs 49070967507/49071263504: win-x64 job iterations (Clang 20 error on libudx Winsock casts -> downgraded to warning; lifecycle test was still Linux-only and skipped -> fixed).
- **Run 49071630068: all 6 jobs passed.** `native-win-x64` (windows-2025, VS 18 clang-cl): `hyperdht.dll` imports `uv.dll` (shipped), no libsodium DLL; 98 `hyperdht_*` exports, 0 `uv_`/`sodium_`/`crypto_`; `ITNET_REQUIRE_NATIVE=1` total 4, 4 passed, 0 skipped (ABI probe compiled with clang-cl). `native-linux-x64`: total 4, 4 passed, 0 skipped; drift check clean.
- **Run 49078640539 (commit 1367212, safe handles/loop thread): all 6 jobs passed.** `native-linux-x64`: drift check clean (including generated libuv bindings); `ITNET_REQUIRE_NATIVE=1` total 16, 16 passed, 0 skipped. `native-win-x64`: total 16, 16 passed, 0 skipped. Managed jobs (4 OS): total 20, 6 passed, 14 skipped (native tests skip without assets), 0 failed.
- Local note: a Windows checkout converts the submodule to CRLF, which breaks libsodium `configure` in WSL; local WSL runs use a clean LF clone of the pinned commit.

### Not executed / open
- Isolation (owner decision 9: Phase 2 item, not a Phase 1 gate criterion, per `docs/phases/02.md`). Confirmed leak paths at the pinned commit: `src/dht_ops.cpp:32` `add_default_bootstrap` adds the 3 public nodes to 8 query types when the routing table is empty, ignoring `use_public_bootstrap=0` and custom nodes; `src/holepunch.cpp:1418` NAT sampling pings public nodes when the table is sparse. Needs a fork patch and an isolation test.
- win-x64 native build verified in CI only; not run on this workstation (no Visual Studio installed).
- `hyperdht.dll` and `uv.dll` depend on the MSVC runtime (`MSVCP140`, `VCRUNTIME140`, `VCRUNTIME140_1`). Packaging must document the VC++ Redistributable requirement or ship the runtime app-local; decide before packaging.
- macOS, ARM64 and other RIDs: **not built, not claimed**.
- NuGet `runtimes/<rid>/native` packaging and notices bundling are not implemented (release work, docs/06-release.md; not a Phase 1 gate criterion).
- Logging infrastructure not yet introduced.

### Acceptance gate

| Criterion | State |
|---|---|
| License and redistribution evidence | **Approved** |
| Pinned commit | **Done** (submodule at `d228d08…`) |
| ABI probes pass | **Passed on linux-x64 and win-x64** (CI runs 49071630068, 49078640539) |
| Generated drift check | **Passed in CI** (runs 49070220531, 49078640539) |
| Native load and lifecycle smoke tests on claimed RIDs | **Passed on linux-x64 and win-x64** (claimed RIDs: these two only; 16/16 in run 49078640539) |
| Safe handles and dedicated loop thread (phase scope) | **Implemented and tested** on linux-x64 and win-x64 |

**Gate result: PASSED (2026-12-13)** for linux-x64 and win-x64 only. Release packaging (NuGet native assets, notices, VC++ runtime) remains open for docs/06-release.md.

### Next action
Phase 2, starting with the isolation fork patch (decision 9) in `InvertedTech/hyperdht-cpp`, plus an isolation test.

---

## Phase 2: Raw HyperDHT transport (gate assessed, awaiting owner decisions)

### Fork patch: network isolation and bootstrapper API (2026-12-13, executed)
- The submodule now tracks branch `itnet` (`.gitmodules`) of InvertedTech/hyperdht-cpp at `12b3ccf`, based on upstream `d228d08`.
- Every change is listed in `native/patches.md`; the pin procedure is in `native/UPDATING.md`.
- `8cbe01d`:
  - Queries on an empty routing table and sparse-table NAT sampling fall back only to the configured bootstrap list (JS dht-rpc parity), not to the three hardcoded public nodes.
  - Adds `hyperdht_create_bootstrapper(loop, host, port, opts)`.
- `12b3ccf`: test-only. Five upstream unit tests relied on the public fallback to keep a query in flight. They now use a silent loopback seed, or explicitly opt in to public bootstrap (the live test).
- Upstream unit suite (`cmake -DHYPERDHT_BUILD_TESTS=ON`, `ctest -L unit`, WSL Ubuntu, GCC 15.2, pinned libuv 1.51.0), 1175 tests:
  - Unpatched `d228d08`: 6 failed.
  - `8cbe01d`: 11 failed (the 6 + the 5 tests fixed in `12b3ccf`).
  - `12b3ccf`: 6 failed, the same 6 as baseline.
  - All 6 are environmental:
    - 5 JS cross-tests (`UdxCross.*`, `NoiseCross.HandshakeWithJS`, `RpcPing.CrossTestWithJS`) cannot spawn `node` in WSL.
    - `HyperDHT.ValidateLocalAddressesFiltersInvalidBinds` fails because WSL owns 10.255.255.254.
  - `DhtOps.FindPeerRandomKey` (live public network, explicit opt-in) passed.
- `native/generate-bindings.sh`: the only drift is the new `hyperdht_create_bootstrapper` (99 functions). `native/build-windows.ps1` now expects 99 exports.
- `native/verify-linux.sh` (linux-x64):
  - 99 `hyperdht_*` exports; 0 `uv_*`, 0 `sodium_*`.
  - `ITNET_REQUIRE_NATIVE=1`: total 16, 16 passed, 0 skipped.
- win-x64 with the `12b3ccf` pin: CI run 49161147076 passed (all 6 jobs).

### Fork JS-parity fixes found by the isolation test (2026-12-13, executed)
The first local-testnet run of the isolation probe failed, which exposed two upstream deviations from JS hyperdht 6.29.1. Both are fixed in the fork and listed in `native/patches.md`; the submodule is now pinned at `1fb13d1`.
- `4a13254`: `listening` fired synchronously inside `listen()`, before the announcer committed. The client then got `-2 peer not found`; the debug log showed the commit after the client's FIND_PEER. `listening` now fires after the first announce cycle, as in JS. New test: `CAPI.ServerListeningWaitsForFirstAnnounceCycle`.
- `1fb13d1`: a node bound to `127.0.0.1` advertised the machine's interface addresses, so holepunch probes went to 172.29.88.171 (the WSL eth0 address) and timed out (`-6`). Loopback-bound sockets now advertise only loopback, as in JS. New test: `HyperDHT.LoopbackBindAdvertisesOnlyLoopback`.
- Upstream unit suite at `1fb13d1`: 1177 tests, 6 failed, the same 6 environmental failures as baseline.

### Isolation test (2026-12-13, executed, WSL Ubuntu)
- `native/isolation-test.sh <lib-dir> [include-dir] [scenario...]` compiles `native/isolation-test/isolation_probe.c` (C API only) and runs it under `strace -f -e trace=sendto,sendmsg,sendmmsg`. It lists every UDP destination and fails if any is not loopback. Scenarios:
  - `no-seed`: no bootstrap nodes. Every operation completes at once (lookups and find_peer 0, announce and puts 1, connect -2). 0 destinations.
  - `silent-seed`: one loopback seed that never answers; 9 operations stay pending and are cancelled (-8). 40 loopback destinations, 0 non-loopback.
  - `testnet`: loopback bootstrapper (`hyperdht_create_bootstrapper`) plus two nodes. Server listens, client connects, opens a stream and echoes. 39 loopback destinations, 0 non-loopback.
- Patched `1fb13d1`: all three scenarios passed.
- Negative control (`ITNET_ISOLATION_EXPECT_LEAK=1`, unpatched `d228d08`, shared build): leak detected as expected. No-seed sent to 656 non-loopback destinations and silent-seed to 672 (the public DHT). The testnet scenario cannot be built there, because the bootstrapper API does not exist upstream.
- CI: the linux-x64 native job now installs `strace` and runs the isolation test after `verify-linux.sh`. The negative control is not run in CI because it contacts the public DHT.
- A CI-equivalent linux-x64 run on a fresh copy at the `1fb13d1` pin: binding drift none; `verify-linux.sh` 16/16 passed, 0 skipped; isolation test passed.
- CI for main `149435f` (isolation test and parity pin): run 49162867327 passed (all 6 jobs).

### Fork patch: abortive stream close (2026-12-14, executed)
- `47e6ee9` adds `hyperdht_stream_destroy`. `hyperdht_stream_close` only ends gracefully and waits for the peer, so managed `Dispose` and cancellation had no deterministic way to abort. The patch is recorded in `native/patches.md`.
- Upstream unit suite at `47e6ee9` (WSL): 1178 tests. The only failures are the same 6 environmental ones; the new `CAPI.StreamDestroyAbortsBothSides` passes.
- Bindings regenerated: 100 functions. `native/build-windows.ps1` now expects 100 exports.

### Managed `IT.HyperDHT` API (2026-12-14, executed)
- New public surface in `src/IT.HyperDHT`:
  - `HyperDhtNode`: `CreateAsync`, `CreateBootstrapperAsync`, `ConnectAsync`, `ListenAsync`, `FindPeerAsync`, `LookupAsync`, `AnnounceAsync`, `UnannounceAsync`, immutable and mutable put/get, `GetState`, `Bootstrapped`, `Hash`, `DisposeAsync`.
  - `HyperDhtServer`: `AcceptAsync`, firewall callback, `CloseAsync`.
  - `HyperDhtStream`: a `System.IO.Stream` with `CloseAsync` (graceful) and `Dispose` (abort).
  - Also: `HyperDhtKeyPair`, options and records types, `HyperDhtException`, and `AddHyperDhtNodeFactory` for DI.
- Supporting `IT.HyperDHT.Native` changes: `HyperDhtNativeConfig`, the `HyperDhtInstance` rewrite, and `HyperDhtNativeException.FromSystem`.
- Every native call runs on the instance's loop thread. Operations are tracked in a registry keyed by id, not `GCHandle`. Native callbacks use `UnmanagedCallersOnly` and are AOT-compatible.
- Received peer records are bounds-checked: at most 1024 peers and 64 relays, and truncated records are rejected before any allocation.
- Unsafe code is limited to small non-async helpers. Marking the class `unsafe` makes async methods unsafe contexts (CS4004).
- Bug found and fixed: `HyperDhtNode.Hash([])` returned zeros. An empty span pins to a null pointer, and native `hyperdht_hash` (like the put calls) returns early on null data even when the length is 0. Empty input now passes a non-null pointer with length 0. This was caught by `Generated_key_pairs_differ_and_hash_is_blake2b_256`.

### Managed tests: `tests/IT.HyperDHT.Tests` (2026-12-14, executed)
- 21 tests:
  - 8 managed-only: wire-format decoding, bounds checks and options validation.
  - 13 need the native library: key pairs, a 4 MB bidirectional stream with graceful close, abort propagation, firewall rejection, unknown key, announce/lookup/find_peer/unannounce, immutable and mutable values, query cancellation, node dispose with pending work, state and bootstrapped event, and the hash test.
- Every native test runs on a private loopback testnet: `hyperdht_create_bootstrapper` on 127.0.0.1 and a free port, with nodes bound to loopback.
- Both `native/verify-linux.sh` and `native/build-windows.ps1 -Verify` now also run this project. Native tests are skipped unless the native library is present, and `ITNET_REQUIRE_NATIVE=1` makes a missing library a failure.
- WSL Ubuntu, linux-x64, `ITNET_REQUIRE_NATIVE=1`:
  - First run: 20/21 passed. The failure was the `Hash([])` bug above.
  - After the fix: 5 consecutive runs, 21/21 each, 0 skipped (5 to 8 s per run).
- Windows (no local native build): `dotnet test --solution IT.Network.slnx -c Release`: 41 total, 15 passed, 26 skipped, 0 failed. Native tests on win-x64 run only in CI.

### Decisions (proposed, reversible)
11. Expose the upstream C++ `HyperDHT::bootstrapper` through a fork-only C function, `hyperdht_create_bootstrapper`.
    - Needed for private-network bootstrap nodes and the Docker bootstrap service.
    - It adds a function and changes no existing signature or struct.
    - If upstream adds an equivalent, switch to upstream's version.

12. Phase 2 delivers only the raw `IT.HyperDHT` API. Transport contracts in `IT.Network.Abstractions` (docs/02-transport.md) are deferred until the raw transport gate passes. **Approved by the owner 2026-12-13.**
13. Network defaults:
    - Private network is the default; Public is an explicit opt-in.
    - Bootstrap endpoints must be IPv4 literals. Hostnames are not resolved.
    - Relaying is not exposed.
14. Stream encryption is the upstream classical Noise/secretstream; there is no PQC at this layer. This is documented on the API.
15. Stream semantics:
    - `Dispose` aborts; `CloseAsync` is graceful.
    - A reader cannot distinguish a graceful close from an abort: both read as end-of-stream.
    - Writes are sent in 64 KiB chunks, at most 16 in flight. Writes pause at 1 MiB buffered and resume at 256 KiB.
    - The accept backlog defaults to 64.
16. Cancelling a connect abandons the wait; a stream that arrives later is aborted. Announce, unannounce and puts cannot be cancelled natively, so cancellation only stops waiting for them.

### JS interoperability (2026-12-14, executed)
- Node.js is used only as a test oracle. Pinned packages are in `tests/interop/hyperdht-6.29.1` and `tests/interop/hyperdht-6.37.0`, each with a `package-lock.json`, installed with `npm ci --ignore-scripts`. The driver is `tests/interop/oracle.js`.
- `tests/IT.HyperDHT.Tests/JsInteropTests.cs` runs 3 theories for each version, so 6 tests. Each uses an isolated loopback testnet whose bootstrapper is a C# node:
  - `CSharp_client_connects_to_JS_server`: 1 MiB + 17 bytes echoed. The JS side checks the length, SHA-256, the remote public key and the handshake hash.
  - `JS_client_connects_to_CSharp_server`: the reverse direction.
  - `Records_and_announcements_interoperate`: C# immutable put read by JS, JS-signed mutable put read by C# (signature verified natively), and announce/lookup in both directions.
- The oracle tests skip when Node.js or the pinned packages are missing. `ITNET_REQUIRE_INTEROP=1` makes that a failure, and both CI native jobs set it.
- CI run 49167125909 (`8d7fe48`) passed all 6 jobs. `IT.HyperDHT.Tests` ran 27/27 with 0 skipped on both linux-x64 and win-x64, and `IT.HyperDHT.Native.Tests` ran 16/16.
- This resolves the 6.37.0 (TeamShare baseline) question for these scenarios: both versions interoperate in both directions.

### Clean consumer native load (2026-12-14, executed)
- Packing is opt-in (`-p:IsPackable=true`). `IT.HyperDHT.Native` carries `runtimes/<rid>/native/` assets. Test packages use the version `0.0.0-consumertest` and are never published.
- `tests/consumer` is a standalone app that references only the packages. It loads the native library through normal NuGet resolution and exchanges bytes between two nodes on a loopback testnet.
- `native/consumer-test.sh` (linux-x64) restores, runs and publishes the consumer inside a digest-pinned .NET SDK container (Ubuntu 24.04, glibc 2.39). The script checks that the container has no gcc/cc/c++/clang/cmake/make/node/npm.
  - CI run 49169330209: `dotnet run` and the RID-specific `publish` both printed `nativeLoaded=True` and `consumer ok: 27 bytes over an encrypted HyperDHT stream`, followed by `consumer test passed`.
  - The step still failed, because its EXIT-trap cleanup could not delete files the root container wrote. Fixed in `d3f19c5` by running the container as the invoking uid:gid with `HOME=/tmp`.
- `native/consumer-test.ps1` (win-x64) passed in CI run 49169330209. **This is not a clean-machine test:** the runner has the MSVC runtime, so a clean Windows load depends on the open VC++ runtime decision.

### Docker bootstrap service (2026-12-14, executed)
- `apps/IT.HyperDHT.Bootstrap` now runs a real `hyperdht_create_bootstrapper` node in place of the Phase 1 placeholder. Usage is in `apps/IT.HyperDHT.Bootstrap/README.md`.
  - Configuration: arguments override environment variables (`--host`/`ITNET_BOOTSTRAP_HOST`, `--port`, `--health-file`, `--log-format simple|json`). The host must be a non-wildcard IPv4 literal.
  - The heartbeat file is written atomically every 10 s after a state probe. `--healthcheck` fails when the heartbeat is older than 30 s.
  - SIGTERM and SIGINT shut down gracefully.
  - Exit codes: 0 clean, 1 unhealthy, 64 usage, 70 runtime failure (including native library unavailable).
- `apps/IT.HyperDHT.Bootstrap/Dockerfile` has three digest-pinned stages:
  1. Ubuntu 24.04 native build with `native/build-linux.sh`.
  2. SDK 10.0.402 locked restore and publish.
  3. `runtime:10.0-noble`, running as non-root `$APP_UID` with a HEALTHCHECK.
  - Both CRLF sources and a missing submodule fail the build.
  - No license label is set until the original-code license is decided.
- Windows smoke tests passed: `--help` exits 0; a bad host, bad port or unknown argument exits 64; `--healthcheck` with a missing file exits 1; a missing native library exits 70.
- `native/docker-bootstrap-test.sh`:
  - Builds the image and starts it on a user-defined bridge (10.231.37.0/24) with a fixed IP, then waits for `healthy`.
  - Checks the runtime uid, and that the runtime image contains no compiler and no SDK.
  - Runs a JS 6.37.0 server and a JS 6.29.1 client in `node:24.21.0-bookworm-slim` containers (digest-pinned). They exchange a verified 64 KiB echo through the bootstrap.
  - Finally checks that SIGTERM gives exit 0.
  - Passed twice in WSL Ubuntu with Docker Desktop. It is added to the CI linux-x64 job.
- **Deviation (resolved by fork `8c96802`, see below):**
  - The C++ bootstrapper binds the advertised host, while JS binds 0.0.0.0.
  - Docker therefore needs host networking or a fixed IP on a user-defined network.
  - Port publishing through Docker NAT was documented as unsupported and untested. `--bind` now covers it (still untested).
- **Finding (NAT traversal, not caused by the bootstrap):**
  - On a flat Docker bridge, JS peers that declare themselves firewalled (the default) complete the handshake through the relay path, but the data stream then times out; tcpdump showed the server receiving data packets and never acking.
  - The result is the same with a pure-JS bootstrapper, extra DHT nodes, same-version peers and small payloads.
  - The container test therefore runs the oracle peers with `firewalled: false`, since they are directly reachable on the bridge.
  - The firewalled holepunch path is left for real NAT testing.

### Avalonia harness controls (2026-12-14, executed)
- `apps/IT.Network.TestHarness/RawNodeSession.cs` with `MainWindow` provides these controls from docs/05-harness.md for the raw layer:
  - Node start/stop and Local/Private/Public network selection. Local runs an in-process loopback bootstrapper; Private takes a custom IPv4 bootstrap list; Public is explicit.
  - Key generation, and seed import through a password box. The hex input is wiped and never logged.
  - Public ID display, listen, connect/disconnect, and UTF-8 send/receive (invalid UTF-8 is shown as hex).
  - A peer list with real byte counters.
  - Node state, polled every 2 s with a 5 s timeout.
- Connections are labelled **classical, NOT post-quantum**, and PQC is shown as unavailable (Phases 3–7). Unexposed metrics (routing statistics, latency, NAT results) show "unavailable".
- Operations run one at a time with a Cancel button, failures are logged as they occur, and the session is disposed when the window closes.
- Not yet provided: file/stream transfer, swarm, relay, throughput, diagnostic export, and the headless CLI runner.
- `tests/IT.Network.TestHarness.Tests` (10 tests):
  - Bootstrap parsing accepts IPv4 endpoints and rejects hostnames, IPv6, port 0 and short addresses.
  - Invalid seed and operation-order errors are reported.
  - End-to-end native test: a Local session listens with an imported seed; a Private session connects through its bootstrapper and receives a message. The test checks byte counters and disconnect propagation, and that the seed never appears in any log line.
- Results:
  - WSL Ubuntu, linux-x64, `ITNET_REQUIRE_NATIVE=1`: 5 consecutive runs, 10/10 each, 0 skipped.
  - Windows without native: 9 passed, 1 skipped.
  - Both native verify scripts now run this project.
- UI smoke test: `IT.Network.TestHarness.exe` (Release, win-x64) ran for 8 s, responding, title "IT.Network Test Harness".
- `dotnet test --solution IT.Network.slnx -c Release` on Windows: 57 total, 24 passed, 33 skipped (native-gated), 0 failed.

### CI evidence for `d3f19c5` (run 49170011645: all 6 jobs passed)
- Both linux-x64 and win-x64, with `ITNET_REQUIRE_NATIVE=1` and `ITNET_REQUIRE_INTEROP=1`, each reported 0 skipped:
  - `IT.HyperDHT.Native.Tests`: 16/16.
  - `IT.HyperDHT.Tests`: 27/27, including the JS interop tests.
  - `IT.Network.TestHarness.Tests`: 10/10.
- linux-x64:
  - The clean consumer test passed, including cleanup.
  - The bootstrap container test passed: the image reached `healthy`, and the JS peers exchanged data through the bootstrap.
  - The isolation test passed.
- win-x64: the package-layout consumer test passed.
- The managed jobs passed on ubuntu-24.04 x64/arm64, windows-2025 and macos-15.

### Real-NAT test preparation (2026-12-14, in progress)
Owner approvals for the NAT evidence work, given one at a time:
- Use the existing `az` session to create one Standard_B2s Ubuntu 24.04 VM in a dedicated resource group `itnet-nat-test`. It has a static public IPv4, UDP 49737 open, and key-only SSH restricted to the owner's IP. Nothing else is touched, and the group is deleted after the test.
- A fork patch separating the bootstrap bind address from the advertised address (option a), so our own bootstrap runs on the VM behind Azure's 1:1 NAT.
- A headless `apps/IT.Network.NatProbe` CLI with a manual (workflow_dispatch) workflow building win-x64/linux-x64 zips.
- Devices: this workstation only (behind its home NAT), the Azure VM, and a GitHub-hosted runner. Cellular CGNAT stays pending.

Fork `8c96802` (bind address):
- `HyperDHT::bootstrapper` takes an optional IPv4 `bind_host`; `hyperdht_create_bootstrapper` uses a non-empty `opts->host` as the bind address. The default (bind the advertised host) is unchanged, and the C ABI is unchanged.
- Fork tests: `CAPI.BootstrapperBindsSeparateAddress` advertises 192.0.2.1, binds 0.0.0.0 and is pinged over loopback; the legacy default still fails to bind the non-local address. `HyperDHT.BootstrapperRejectsInvalidInputs` covers an IPv6 or invalid bind host.
- Fork unit suite (WSL, `ctest -L unit`): 1179 tests, the same 6 environmental failures and no new ones.
- Managed: `HyperDhtNode.CreateBootstrapperAsync(..., bindAddress)`. The bootstrap app gets `--bind`/`ITNET_BOOTSTRAP_BIND`. New tests: `Bootstrapper_binds_a_separate_address_and_advertises_its_endpoint` and the IPv6 bind rejection.
- Bug fixed: the bootstrap app did not catch `HyperDhtNativeException`, so a bind failure crashed with exit 134 instead of the documented exit 70.
- Evidence:
  - WSL `native/verify-linux.sh`: Native 16/16; HyperDHT 22 passed and 6 skipped (the JS oracle tests; Node.js is not installed in this WSL, and CI runs them); Harness 10/10.
  - Bindings drift: none.
  - App, end to end in WSL: `--host 192.0.2.1` without `--bind` exits 70 (`address not available`); `--bind 0.0.0.0` logs "advertising 192.0.2.1:49811 (bound 0.0.0.0:49811)" and SIGINT exits cleanly; `--bind ::1` exits 64.
  - Windows Release build: 0 warnings.
- CI run 49206824345 for `319a1c2` **failed** in the linux-x64 bootstrap container test: `native/docker-bootstrap-test.sh` still grepped for the old "Bootstrap node listening on" start log. The JS peers, the echo and the SIGTERM exit all passed. The local evidence above had not run the container test. Fixed by matching the new "advertising … (bound …)" message.

NatProbe CLI (`apps/IT.Network.NatProbe`):
- `listen` echoes on a HyperDHT server. `connect` measures connect time and RTT pings, then sends a bulk payload concurrently and checks it with SHA-256. Output is JSON lines.
- Each probe records the OS/RID/version, whether bootstrap succeeded (with port preservation), and the path. The path is derived from the native punch/relay counter delta (`open`, `holepunch-consistent`, `holepunch-random`, `relay`, or `unclassified`); hyperdht-cpp has no NAT-type getter. Failures report the stage plus the error domain and native code.
- Addresses print only as a class (`public`, `private`, `cgnat`, `loopback`, …) and a port, unless `--show-ips` is given. Bootstrap endpoints must be IPv4 literals (no DNS).
- `--bind` selects the local IPv4. Exit codes: 0 ok, 2 probe failed, 64 usage, 70 internal.
- New public API: `HyperDhtNode.GetStatisticsAsync` / `HyperDhtNodeStatistics` (the punch and relay counters).
- Tests (`tests/IT.Network.NatProbe.Tests`) cover option parsing and rejection, address classes, path derivation, a loopback end-to-end listen/connect (300000 bytes plus 3 pings, with `sha256Match` and no address leak), and an unknown key failing at `connect` with native code -2.
- Evidence:
  - Windows: 28 passed, 2 skipped (no local native).
  - WSL `native/verify-linux.sh`: NatProbe 30/30; Native 16/16; HyperDHT 22 passed and 6 skipped (JS oracle); Harness 10/10.
  - Windows Release build: 0 warnings.
- Workflow `.github/workflows/natprobe.yml` (`ac84a34`): a locked solution restore runs first, then the RID publish uses `-p:RestoreLockedMode=false`, because the RID-less lock files do not list runtime packs (NU1004). Build-only run 49208817737 succeeded.

### Real-NAT results (2026-12-14, executed)
Setup:
- Azure VM `natvm` (eastus, Ubuntu 24.04.5) built from `0118c65` and fork `8c96802`.
- Four bootstrap nodes run as systemd units on UDP 49737-49740 (`--host <public> --bind 0.0.0.0`, one health file each), all on one public IP.
- Probes: `--no-local` (forces the public path) unless noted, with a 1 MiB echo plus 10 RTT pings. Raw JSON lines are kept outside the repo (addresses redacted).

| Scenario | Result | Connect | RTT median | Notes |
|---|---|---|---|---|
| WSL (double NAT: home router and WSL NAT) → VM listener | ok, sha256 match | 172 ms | ~36 ms | |
| VM → WSL listener | ok, sha256 match | 144 ms | ~37 ms | Not port-preserving: bound 48885, seen 58807 |
| Windows host (home NAT, win-x64 workflow bundle) → VM | ok, sha256 match | 158 ms | ~37 ms | |
| VM → Windows listener | ok, sha256 match | 136 ms | ~37 ms | Bound 59720, seen 59723 |
| GitHub ubuntu-24.04 runner → WSL listener (run 49209133071) | ok, sha256 match | 127 ms | 37.9 ms | Listener counted 5 consistent punches |
| GitHub windows-2025 runner → WSL listener (run 49209133071) | ok, sha256 match | 329 ms | 66.3 ms | Listener counted 5 consistent punches |
| Windows → WSL, same NAT, local connections allowed | ok, sha256 match | 126 ms | 0.39 ms | Private LAN path |
| WSL → Windows, same NAT, local connections allowed | **failed** at connect: native -6 `holepunch timeout` | | | Not investigated; possibly host firewall on the Windows listener. Not a gate item |
| WSL → Windows, same NAT, `--no-local` (fixed fork `6a13dee`) | **failed cleanly** at connect: native -5 `holepunch failed` | | | Before the fix this crashed the process (below) |

Observations:
- Client-side counters were all 0, so the path is `unclassified` (direct after the handshake, with no client punch round and no relay). The listener did count punch rounds.
- `publicEndPoint` stayed null on every node, so the NAT type is unknown. The likely cause is that all bootstraps share one IP, which gives the NAT sampler too few distinct samples. Not verified.
- Not covered: CGNAT, cellular, symmetric NAT, and relay through a third peer.
- Teardown (2026-12-14): the local listeners were stopped, and `az group delete -n itnet-nat-test --yes` completed (`az group exists` returns false). The VM's SSH key stayed in the local session directory and was never committed.

**Memory-safety finding (fixed in fork `6a13dee`):**
- Symptom: same-NAT `--no-local` connects crashed the client deterministically. Windows exited with 0xC0000374 (heap corruption); Linux printed glibc "double free or corruption" and aborted. Loopback did not reproduce it.
- Cause: a gdb backtrace showed the abort in `Holepuncher::destroy()`, called from a punch timer. Clearing `on_reset_` in place dropped the last `shared_ptr<PunchState>`. `~PunchState` then ran `~Holepuncher`, which destroyed the same closure a second time.
- Fix: `destroy()` moves its callbacks into locals before clearing them, and `PunchState::complete()` pins itself with `shared_from_this()`.
- Evidence:
  - Regression test `Holepuncher.DestroyReleasingLastOwnerReferenceIsSafe` aborts without the fix ("free(): double free detected in tcache 2") and passes with it.
  - Fork unit suite: 1180 tests, with the same 6 environmental failures.
  - The real-network scenario now fails cleanly (row above). With the win-x64 bundle from natprobe run 49210345177 (`2d91530`), Windows → WSL same-NAT `--no-local` also fails cleanly (native -5, exit 2) instead of 0xC0000374.
  - CI run 49210305397 for `2d91530`: all 6 jobs passed.
- Reported upstream with owner approval (2026-12-14): issue jjacke13/hyperdht-cpp#4 and PR jjacke13/hyperdht-cpp#5. The PR is the same commit rebased onto upstream `main` `d228d08`, which still had the bug. Verified on that base: the new test aborts without the fix and passes with it; `ctest -L unit` runs 1176 tests with the same 6 environmental failures.
- The windows-2025 runner and Windows-host bundles above were built before the fix.

### Phase 2 gate assessment (2026-12-14)
| Criterion | State | Evidence |
|---|---|---|
| Two C# nodes exchange bytes | **Met** (linux-x64, win-x64) | `Streams_carry_bytes_both_ways_and_close_gracefully` (4 MB); consumer; harness end-to-end |
| JS interop both ways, pinned versions | **Met** for 6.29.1 and 6.37.0 | CI run 49167125909, 27/27 on both RIDs |
| Cancellation/disposal tests | **Met** | `Query_cancellation_reaches_the_native_query`, `Disposing_a_node_fails_pending_work_and_closes_streams`, `Disposing_a_stream_aborts_the_peer`; harness disconnect propagation. Connect cancellation (decision 16) has no dedicated test |
| Isolated network test | **Met** (linux-x64) | strace isolation test in CI, plus a negative control against unpatched upstream |
| Clean consumer native load | **Met for linux-x64**; **win-x64 pending (accepted by owner 2026-12-13)** | Toolchain-free container (above). win-x64 is a package-layout test only until the VC++ runtime decision |
| Real NAT evidence or pending status | **Met (accepted by owner 2026-12-14)**, with gaps pending | Home NAT and double NAT ↔ cloud VM, and GitHub runners → home double NAT, all passed (Real-NAT results above). A double free found during testing is fixed in fork `6a13dee`. Same-NAT connects fail cleanly. CGNAT, cellular and symmetric NAT are still pending; NAT type unknown |

**Gate result: PASSED (owner acceptance 2026-12-14).** Owner decisions:
1. ~~Decision 12: defer `IT.Network.Abstractions` transport contracts until after the raw gate.~~ **Approved 2026-12-13.**
2. ~~Whether win-x64 clean-machine load may stay pending until the VC++ runtime packaging decision (docs/06-release.md), or must be resolved now.~~ **Owner decision 2026-12-13: stays pending until release packaging** (option a; static `/MT` and bundled redistributables were not chosen).
3. ~~Whether the partial real-NAT evidence above, with CGNAT, cellular and symmetric NAT recorded as **pending**, satisfies this gate.~~ **Owner decision 2026-12-14: accepted.** CGNAT, cellular and symmetric NAT stay pending as opt-in Internet tests.

### Next action
Phase 2 gate passed. If upstream merges jjacke13/hyperdht-cpp#5, the fork patch `6a13dee` can be dropped at the next upstream sync.

---

## Phase 3: Cryptography and identity

- **Started:** 2026-12-14, base commit `df98602`.
- **Platforms:**
  - Windows 10.0.26300 x64, .NET SDK 10.0.402.
  - WSL Ubuntu 26.04 x64 with OpenSSL 3.5.5.

### Increment 1: algorithm providers (`IT.Cryptography`)

**Provider strategy (assumption, owner may reverse).** The owner was unavailable for the provider question, so option A was applied because it matches docs/03-security.md:
- Each algorithm uses the .NET platform implementation when the runtime supports it, and otherwise falls back to the managed implementation.
- Option B (BouncyCastle only) and option C (platform only, failing where unsupported) were not chosen.
- Callers can pin an explicit ordered provider list through `CryptoProviderSet`. An algorithm that no listed provider offers throws `CryptoAlgorithmUnavailableException`; it is never simulated.

**Managed provider.** BouncyCastle.Cryptography 2.7.0, MIT licence; the licence was checked on the NuGet package metadata and upstream repository. It is pinned in `Directory.Packages.props` and locked in `packages.lock.json`. No primitives are implemented in this repository.

**Platform probe results (.NET 10):**

| Algorithm | Windows 10.0.26300 (CNG) | Ubuntu 26.04 (OpenSSL 3.5.5) |
|---|---|---|
| ML-DSA-87 | Platform | Platform |
| ML-KEM-1024 | Platform | Platform |
| X25519 | Managed fallback. CNG `curve25519` can generate keys, but importing an explicit private key (with or without Q) throws "The requested operation is not supported", so deterministic keys are impossible | Managed fallback; `curve25519` throws `PlatformNotSupportedException` |
| Argon2id | Managed (no .NET API) | Managed (no .NET API) |

Platform X25519 is enabled only if it passes the RFC 7748 self-test at startup. CI run 49214194352 confirmed that Ubuntu 24.04 (OpenSSL 3.0) and macOS-15 use managed ML-DSA, ML-KEM and X25519.

SHA-512, HKDF and AES-256-GCM come from .NET on every supported platform and are not behind the provider abstraction.

**Interface contracts:**
- Signing keys are 32-byte ML-DSA-87 seeds; signing is hedged (randomised) and the context is at most 255 bytes.
- ML-KEM-1024 keys are 64-byte d‖z seeds (FIPS 203).
- X25519 rejects an all-zero shared secret (small-order peer).
- `Argon2idParameters` enforces the RFC 9106 domain, a salt of at least 16 bytes and output of at least 4 bytes.
- Wrong-length inputs throw `CryptographicException`, and so do invalid ML-KEM encapsulation keys. A wrong-length signature fails verification.
- Bounded KDF limits for key files belong to the key-file format increment.

**Known-answer vectors** are in `tests/IT.Cryptography.Tests/Vectors`:

| Source | Vectors |
|---|---|
| NIST ACVP-Server, pinned commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | ML-DSA-87 keyGen (5) and sigVer (7, including invalid signatures); ML-KEM-1024 keyGen (3), decapsulation (10) and encapsulation-key check (10) |
| RFC 7748 §6.1 | X25519 |
| RFC 9106 §5.3 | Argon2id |

In the ACVP decapsulation vectors, `testPassed=false` ("modified ciphertext") cases list the FIPS 203 implicit-rejection secret as `k`. The test therefore requires every case to reproduce `k`. A first version that expected a mismatch failed on tcId 97 for both providers, which confirmed this reading.

**Tests:** `tests/IT.Cryptography.Tests`, 25 tests:
- Known-answer tests run for each provider.
- Cross-provider tests: platform signs and managed verifies, and the reverse; KEM in both directions; identical public keys from the same seed.
- Context binding, tamper and length rejection, small-order X25519, Argon2id parameter validation, and provider resolution.
- A provider lacking an algorithm on the current runtime is reported as **skipped**, never passed.

| Command | Platform | Result |
|---|---|---|
| `dotnet test tests/IT.Cryptography.Tests -c Release` | Windows | 22 passed, 0 failed, 3 skipped (platform X25519 unavailable) |
| same | WSL Ubuntu 26.04 | 22 passed, 0 failed, 3 skipped (platform X25519 unavailable) |
| `dotnet build IT.Network.slnx -c Release` | Windows | 0 warnings, 0 errors |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` | Windows | 113 total, 74 passed, 0 failed, 39 skipped (the other skips are native tests needing the native build) |
| CI run 49214194352 (`5a2d470`), all jobs | ubuntu-24.04 x64/arm64, macos-15 arm64, windows-2025, native linux-x64/win-x64 | **Passed.** Platform ML-DSA-87, ML-KEM-1024 and X25519 are unavailable on Ubuntu 24.04 and macOS-15: 12 platform tests skipped and all known-answer tests ran on the managed provider. windows-2025 matches local Windows (3 platform X25519 skips) |

**Failures fixed during the increment:**
- On Ubuntu the ek-check test expected exactly `CryptographicException`, but OpenSSL throws a subclass. The tests now accept any `CryptographicException`, which matches the contract.
- The decapsulation-vector interpretation described above.

The project is added to `native/verify-linux.sh` and `native/build-windows.ps1`.

**Not yet verified:** NativeAOT publish with BouncyCastle (trim and AOT warnings), to be checked before release packaging.

### Increment 2: identity suites and canonical peer IDs (proposal, not frozen)

Implemented:
- `IT.Cryptography.IdentitySuite` and `IdentitySuiteRegistry`. The default registry holds one suite, `mldsa87-sha512` (ML-DSA-87 keys, 512-bit SHA-512 fingerprint).
- Suite IDs are 1–32 characters of `[a-z0-9-]` and must start with a letter.
- Custom identity suites cannot be created yet; adding one is a code change that needs review.

**Fingerprint (proposal v1):**
```
SHA-512( "IT.Network identity fingerprint v1" || 0x00 || u8 len(suiteId) || suiteId || u32be len(pk) || pk )
```

**Peer ID.** `IT.Identity.PeerId` uses the form `it1:<suite>:<base32 fingerprint>`:
- Lowercase RFC 4648 base32 without padding; 103 characters, 122 in total.
- Strict decoding rejects uppercase, padding, whitespace, characters outside the alphabet, wrong lengths, nonzero trailing bits, unknown suites, and input over 256 characters.
- `Matches(publicKey)` compares fingerprints in fixed time.
- Parsing takes a registry, defaulting to `IdentitySuiteRegistry.Default`.

**Vectors.** `tests/IT.Identity.Tests/Vectors/peerid-mldsa87-sha512.json` covers 3 cases built from the ACVP ML-DSA-87 keyGen public keys. They are generated by `generate_peerid_vectors.py` using only Python `hashlib` and `base64`, so they are independent of the C# implementation. The script is committed so the vectors can be reproduced.

**Tests:** `tests/IT.Identity.Tests`, 32 tests:
- The independent vectors and their round-trip.
- RFC 4648 §10 base32 vectors.
- Non-canonical rejection and a round-trip for every byte length from 0 to 70.
- Registry rules, suite ID syntax, and domain separation.

| Command | Platform | Result |
|---|---|---|
| `dotnet test --project tests/IT.Identity.Tests -c Release` | Windows | 32 passed, 0 failed, 0 skipped |
| same | WSL Ubuntu 26.04 | 32 passed, 0 failed, 0 skipped |
| `dotnet build IT.Network.slnx -c Release` | Windows | 0 warnings, 0 errors |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` | Windows | 145 total, 106 passed, 0 failed, 39 skipped (native tests needing the native build) |

**To freeze before release (owner review):** the suite identifier, the fingerprint domain string and layout, and the vectors.

### Increment 3: encrypted key files (proposal v1, not frozen)

`IT.Identity.EncryptedKeyFile` adds `Seal`/`Open` and `WriteAtomicAsync`/`ReadAsync`. Integers in the layout are big-endian:
```
"ITNETKEY" | u8 version=1 | u8 kdf=1 (Argon2id v0x13) | u8 aead=1 (AES-256-GCM) | u8 len(contentType) | contentType
| u32 t | u32 m(KiB) | u32 p | salt[16] | nonce[12] | u32 len(ct) | ct | tag[16]
```

**Construction:**
- Key: Argon2id(passphrase, salt), 32 bytes.
- AES-256-GCM, with every header byte as associated data.
- Salt and nonce are fresh random values for each seal.
- The passphrase is caller-supplied bytes, either a password or an external secret for unattended use.
- The content type (for example `it.identity.primary.mldsa87`) is authenticated and must match on open, so one kind of key file can't be substituted for another.
- Unknown versions, KDFs or AEADs are rejected (`Unsupported`); there is no implicit migration.
- The derived key is cleared on a best-effort basis.

**Bounds (`KeyFileLimits`, proposed defaults):**
- Writing defaults to RFC 9106 §4's second recommended option (t=3, m=64 MiB, p=4), with a minimum of t≥2 and m≥19 MiB.
- Reading rejects t>16, m>1 GiB, p>16 or a payload over 64 KiB before deriving a key.
- `ReadAsync` refuses files above the size bound.

**Errors.** `KeyFileError` has the values `Malformed`, `Unsupported`, `LimitsExceeded`, `ContentTypeMismatch` and `AuthenticationFailed`. A wrong passphrase and a tampered file are deliberately indistinguishable.

**Atomic writes.** The file is written to a new temp file in the same directory with WriteThrough and `Flush(true)`, then renamed over the target. It is created with mode 0600 on Unix, and the temp file is deleted on failure or cancellation. Durability of the directory entry after power loss is best effort, since there is no directory fsync.

**Vectors.** `tests/IT.Identity.Tests/Vectors/keyfile-v1.json` holds 3 files produced by `generate_keyfile_vectors.py`, using Python argon2-cffi 25.1.0 and cryptography 51.0.1 (test oracle only) with fixed salt and nonce. C# opens all of them, which confirms the layout, the authenticated header and the KDF wiring against an independent implementation.

**Tests:** 9 new tests in `IT.Identity.Tests`:
- Round-trip, at both the cheap test parameters and the real defaults.
- Independent vectors.
- Wrong passphrase.
- A sweep flipping bit 0 and bit 7 of every byte, where every case must be rejected.
- Every truncation length and trailing data.
- Version, content type and limit checks before key derivation.
- Argument validation.
- Atomic replace leaving no temp files, the 0600 mode on Unix, cancellation leaving the old file intact, and the read size bound.

| Command | Platform | Result |
|---|---|---|
| `dotnet test --project tests/IT.Identity.Tests -c Release` | Windows | 41 passed, 0 failed, 0 skipped |
| same | WSL Ubuntu 26.04 | 41 passed, 0 failed, 0 skipped (includes the 0600 check) |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` | Windows | 154 total, 115 passed, 0 failed, 39 skipped (native tests needing the native build) |
| CI run 49216327936 (`c0e6c11`) | ubuntu-24.04 x64/arm64, macos-15, windows-2025, native linux-x64/win-x64 | **Passed** (all 6 jobs). CI run 49215338919 (`c11c7b6`, increment 2) also passed all 6 jobs |

**To freeze before release (owner review):**
- The layout.
- Magic and IDs.
- Default and limit values.
- Content type naming.
- The migration policy for future versions.

### Format choices (proposals, not frozen)
These will be implemented in later increments as clearly marked proposals and frozen only after owner review:
- Identity suite ID (`mldsa87-sha512`, implemented in increment 2).
- Fingerprint domain-separated encoding (implemented in increment 2).
- Encrypted key file format (Argon2id + AES-256-GCM, implemented in increment 3).
- Device delegation and revocation records and their signing contexts (implemented in increment 4).
- Mnemonic format (BIP-39 24 words candidate; wordlist licence to be verified).

### Increment 4: device delegation and revocation (proposal v1, not frozen)
Mnemonic recovery is **blocked on an owner decision** (mnemonic format; the owner was asked and has not answered), so this increment implemented delegation first, as planned.

**Code (`src/IT.Identity`):**
- `IdentityKey`: `Generate`, `FromSeed` (deterministic from the 32-byte ML-DSA seed), `PublicKey`, `PeerId`, `ExportSeed`, and `Dispose`, which zeroes the seed. Signing is `internal` and takes a fixed `SigningDomain`. **There is no public signing API**; a reflection test asserts this.
- `SigningDomain`: FIPS 204 ML-DSA context strings `IT.Network device delegation v1` and `IT.Network device revocation v1`.
- `IdentityPublicKey`: suite plus key, with value equality and `PeerId`.
- `DeviceDelegation` layout: `ITNETDLG` | version 1 | primary key (`u8 idLen | suite id | u16 pkLen | pk`) | device key | 16-byte random delegation ID | i64 issued (Unix seconds) | i64 expires (0 = none) | u16 sigLen | ML-DSA-87 signature over all preceding bytes.
- `DeviceRevocation` layout: `ITNETRVK` | version 1 | primary key | device key (added in increment 5 after review) | delegation ID | i64 revokedAt | u16 sigLen | signature.
  - A revocation applies only when the primary key, device key and delegation ID all match. This makes each device individually revocable.
- `Check(now, revocations)` returns `Valid`, `NotYetValid`, `Expired` or `Revoked`.
- Decoding is strict:
  - Records are capped at 16 KiB.
  - Exact lengths are required and trailing data is rejected.
  - Suites must be registered and timestamps must be in range.
  - Malformed input throws `FormatException`; a bad signature throws `CryptographicException`.

**Tests (`DelegationTests`, 7 new):**
- Seed determinism and disposal; no public signing method.
- Round-trip with verification under the platform-first and managed-only provider sets.
- Validity window boundaries; self-delegation and expiry ≤ issued are rejected.
- Per-device revocation, and a revocation from a different primary does not apply.
- Tamper sweep across the header and a stride through the record; truncation, trailing bytes and oversize records are rejected.
- Wrong-signer and wrong-domain (revocation context) signatures are rejected; swapping the primary key or mixing record types fails.
- An unregistered suite is rejected.

A code-review agent reviewed increments 2–4 (`0933e44..HEAD` plus this increment) and reported no significant issues.

| Command | Platform | Result |
|---|---|---|
| `dotnet build IT.Network.slnx -c Release` | Windows | 0 warnings, 0 errors |
| `dotnet test --project tests/IT.Identity.Tests -c Release` | Windows | 48 passed, 0 failed, 0 skipped |
| same (plus `IT.Cryptography.Tests`) | WSL Ubuntu 26.04 | Identity 48 passed; Cryptography 22 passed, 3 skipped (platform X25519) |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` | Windows | 161 total, 122 passed, 0 failed, 39 skipped (native tests needing the native build) |
| CI run 49217503859 (`45fa49b`) | ubuntu-24.04 x64/arm64, macos-15, windows-2025, native linux-x64/win-x64 | **Passed** (all 6 jobs) |

### Increment 5: peer trust hooks (`IT.Identity.Trust`, proposal, not frozen)
`IPeerTrustProvider.EvaluateAsync(AuthenticatedPeer)` returns one of three levels:
- `Trusted`.
- `Untrusted`: authenticated, but no trust granted. Authentication is not authorization.
- `Rejected`.

`AuthenticatedPeer` holds the device identity that a secure session authenticated, plus an optional delegation. The constructor rejects a delegation issued to a different device. It also holds an optional, unauthenticated contact name.

Built-in providers:
- `PeerTrustProviders.Open`: always returns `Untrusted`.
- `PinnedTrustProvider`: trusts explicitly pinned device peer IDs, for QR or invite pairing.
- `DelegationTrustProvider`: trusts devices with a valid delegation from a trusted primary identity, which covers personal and organizational trust.
  - A delegation from a trusted primary that is expired, not yet valid or revoked is `Rejected`.
  - Revocations are fed in with `Revoke`. A device revoked by a trusted primary is `Rejected` even if it does not present its delegation.
- `TofuTrustProvider` with `ITofuStore` (in-memory implementation included):
  - The first device peer ID seen for a contact name is `Untrusted`; it is bound to the name when the acceptance is committed.
  - Later connections with the bound peer ID are `Trusted`.
  - A different peer ID for that name is `Rejected` until the binding is removed manually.
- `BlocklistTrustProvider`: rejects a blocked device, or a device whose delegating primary is blocked.
- `PeerTrustProviders.FromDelegate`: application authorization hook.
- `PeerTrustProviders.Combine`: any `Rejected` vetoes; otherwise any `Trusted` wins; otherwise `Untrusted`.

Trust evaluation has two steps:
- `EvaluateAsync` must have no lasting side effects, because a later provider in `Combine` may still veto the peer.
- `CommitAsync` stores state such as a TOFU binding. It is called only after the peer is accepted, and has no default implementation, so wrappers must forward it.
- `EvaluateAndCommitAsync` runs both steps. A failed commit, for example after losing a concurrent TOFU race, becomes `Rejected`.

**Deferred:** whether a session accepts `Untrusted` peers is a policy decision for `IT.Network.Security` (Phase 5).

**Review fixes.** A code-review agent found three issues. All are fixed and covered by tests, and the re-review reported no remaining issues:
1. **TOFU bound during evaluation.** A peer that another provider vetoed could claim a contact name. Fix: the two-step evaluate and commit.
2. **Revocation could be dodged.** A revoked device could avoid the veto by not presenting its delegation. Fix: the revocation record now carries the device key; this changes the unfrozen proposal.
3. **First-use TOFU failed open without a commit.** Fix: first use is now `Untrusted`, and `CommitAsync` has no default implementation.

**Tests (`PeerTrustTests`, 7 new; `DelegationTests` extended with revocation device and tamper checks):**
- Open provider.
- Delegation bound to the device.
- Pin and unpin.
- Delegation validity, expiry, revocation, a withheld delegation from a revoked device, and an untrusted primary.
- TOFU first use, mismatch, and manual re-trust; evaluation alone binds nothing and trusts nothing.
- TOFU under a veto does not bind; a lost commit race fails.
- Combine: a blocked primary vetoes a pinned device, rejection short-circuits, and application hooks are called.

| Command | Platform | Result |
|---|---|---|
| `dotnet build IT.Network.slnx -c Release` | Windows | 0 warnings, 0 errors |
| `dotnet test --project tests/IT.Identity.Tests -c Release` | Windows | 55 passed, 0 failed, 0 skipped |
| same (plus `IT.Cryptography.Tests`) | WSL Ubuntu 26.04 | Identity 55 passed; Cryptography 22 passed, 3 skipped (platform X25519) |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` | Windows | 168 total, 129 passed, 0 failed, 39 skipped (native tests needing the native build) |

### Transport key policy (existing, verified)
Phase 2 `HyperDhtKeyPair` already satisfies the policy:
- `Generate` draws a fresh 32-byte seed from `RandomNumberGenerator`.
- No API derives a transport key from a PQC identity, and `IT.HyperDHT` does not reference `IT.Identity` or `IT.Cryptography`.
- `HyperDhtConnectOptions.KeyPair` and `ListenAsync(keyPair)` already support persistent, ephemeral and multiple transport identities.

Rotating and per-swarm lifecycles, and signed contact records that bind transport keys to identities, belong to Discovery and Swarm (`docs/04-networking.md`). They are not implemented in Phase 3.

### NativeAOT check (2026-12-15, executed)
A throwaway console app (kept outside the repository, in the session workspace) set `PublishAot=true` and `TreatWarningsAsErrors=true` and referenced `IT.Identity`. It exercised:
- ML-DSA-87 delegation sign and verify.
- ML-KEM-1024 encapsulate and decapsulate.
- X25519.
- An Argon2id key file round-trip.
- Peer IDs.

It ran under both the default provider set and a managed-only provider set.

| Command | Platform | Result |
|---|---|---|
| `dotnet publish -c Release -r linux-x64` | WSL Ubuntu 26.04, clang | **Passed**: no trim or AOT warnings; 2.85 MB binary; all checks `True`. Default set: ML-DSA and ML-KEM from `dotnet-platform`, X25519 and Argon2id from `bouncycastle`. Managed set: everything from `bouncycastle` |
| same with `-r win-x64` | Windows | **Not executed.** The local VS 2026 install has no `vcvarsall.bat`, so ILCompiler reports "Platform linker not found". This is a local toolchain problem |

**Security finding: SDK 10.0.402 ships runtime and ILCompiler 10.0.13, which is affected by GHSA-p3jp-9v83-76w9.**
- The advisory is CVE-2026-111497, a high-severity out-of-bounds write in the .NET Brotli decoder. It is fixed in 10.0.14.
- NuGet audit failed the AOT publish with NU1903. The smoke app pinned `RuntimeFrameworkVersion=10.0.14` rather than suppressing the warning.
- **Resolved (owner decision 2026-12-13): SDK bumped to 10.0.405 (runtime 10.0.16, the 2026-12-08 security release).**
  - Changes:
    - `global.json` pins 10.0.405, still with `rollForward: disable`.
    - `Directory.Packages.props` moves Microsoft.Extensions.* from 10.0.13 to 10.0.16.
    - The bootstrap Dockerfile pins `sdk:10.0.405-noble` and `runtime:10.0.16-noble` by digest.
    - Lock files are regenerated; the diff contains only 10.0.13→10.0.16 versions and content hashes.
  - Local SDK: installed with `dotnet-install.ps1` to `%LOCALAPPDATA%\dotnet-10.0.405`, because the system install has only 10.0.402. WSL SDK installed into `/opt/dotnet`, alongside 10.0.402.
  - Results:

    | Command | Platform | Result |
    |---|---|---|
    | `dotnet restore IT.Network.slnx --force-evaluate`, then `dotnet build IT.Network.slnx -c Release` | Windows, SDK 10.0.405 | 0 warnings, 0 errors |
    | `dotnet test --solution IT.Network.slnx -c Release --no-build` | Windows, SDK 10.0.405 | 172 total, 133 passed, 0 failed, 39 skipped (unchanged from 10.0.402) |
    | Cryptography and Identity tests | WSL Ubuntu 26.04, SDK 10.0.405 | Cryptography 22 passed, 3 skipped; Identity 55 passed |
    | AOT smoke app `dotnet publish -r linux-x64`, **without** the `RuntimeFrameworkVersion` pin | WSL, SDK 10.0.405 | **Passed**: no NU1903, no trim or AOT warnings; all checks `True`; 2.85 MB |
    | CI run 49330066944 (`4b9a9db`), all 6 jobs | ubuntu-24.04 x64/arm64, macos-15, windows-2025, native linux-x64/win-x64 | **Passed** with SDK 10.0.405 from `global.json` |
    | Docker bootstrap image build | Not executed | Digests verified only by registry lookup |
  - Release note (pending, for 06-release work): framework-dependent consumers need runtime 10.0.14 or later to get the Brotli fix.
- **NativeAOT CI job (owner decision 2026-12-14: option A, all four runner RIDs).**
  - The new `tests/IT.Network.AotSmoke` replaces the throwaway app. It is in the solution and built with JIT by the managed jobs; `dotnet test` ignores it because it is not a test project.
  - It prints the provider resolved for each algorithm, then checks:
    - ML-DSA-87 delegation sign, verify and tamper rejection.
    - ML-KEM-1024.
    - X25519.
    - Each of these for both the default and the managed-only provider sets.
    - The Argon2id key file round trip and wrong-passphrase rejection.
    - A peer ID text round trip.
  - Any failure exits with 1.
  - New CI job `aot-smoke`, one per RID (linux-x64, linux-arm64, win-x64, osx-arm64):
    - Locked restore without `-r`; `RuntimeIdentifiers` in the smoke project puts every RID in its lock file.
    - `dotnet publish -r <rid> --no-restore` with PublishAot and warnings as errors.
    - Runs the native binary.
  - A first attempt with `publish -r` (which restores implicitly) failed locked restore with NU1004: the `-r` flowed to the RID-agnostic library lock files. Fixed by restoring separately.
  - Local results:

    | Command | Platform | Result |
    |---|---|---|
    | `dotnet run --project tests/IT.Network.AotSmoke -c Release` (JIT) | Windows | All checks PASS |
    | `dotnet restore` then `dotnet publish tests/IT.Network.AotSmoke -c Release -r linux-x64 --no-restore` with `GITHUB_ACTIONS=true` (locked mode) | WSL, SDK 10.0.405 | **Passed**: no warnings; ELF x86-64, 2.6 MB; all checks PASS; exit 0 |
    | win-x64, linux-arm64, osx-arm64 | Local | Not executed locally; CI only |
    | CI run 49344374913 (`d1f4fe6`) | GitHub-hosted | **AOT smoke passed on linux-x64, linux-arm64 and win-x64**; all other Linux and Windows jobs passed. **osx-arm64 AOT and the macos-15 managed job were not executed**: "The job was not acquired by Runner of type hosted even after multiple attempts" (macOS arm64 capacity). A re-run (attempt 2) was still queued after about 20 minutes and was superseded |
  - CI run 49350806879 (`a2cdd52`): all 8 Linux and Windows jobs **passed**, including AOT smoke for linux-x64, linux-arm64 and win-x64. macos-15 managed and osx-arm64 AOT were **not executed**: still queued for a hosted runner when recorded. `continue-on-error` does not stop a queued job from keeping the run "in progress". In practice, a run's evidence is recorded once the non-macOS jobs finish; macOS results are added when a runner is acquired.
  - **macOS CI is non-blocking** (decision 2026-12-14). The owner raised the delay; I chose option A while the owner was unavailable, and the owner can revise it. macOS jobs keep running with `continue-on-error` and `timeout-minutes: 30`. They are recorded per run as passed or "not executed (runner capacity)", never as passed when they did not run. macOS has no AOT evidence yet. The managed macos-15 job passed on every earlier run that acquired a runner.

### Increment 6: harness identity controls (2026-12-15)
The Avalonia harness has a new "Post-quantum identity" panel, backed by `IdentitySession` (`apps/IT.Network.TestHarness`). It can:
- Generate an ML-DSA-87 identity.
- Save it as an encrypted key file (Argon2id default parameters, content type `it.identity.primary.mldsa87`, atomic write).
- Load it with a passphrase.
- Show the peer ID.
- Show the provider resolved for each algorithm ("unavailable" when none).

The seed is never displayed, and the UTF-8 passphrase bytes and exported seed are zeroed after use. The panel states that connections remain classical until Phase 4. The Ed25519 panel is renamed "Transport key (Ed25519, classical)" to avoid confusion. Delegation creation and trust status are not exposed in the UI yet; trust status needs authenticated sessions (Phase 4).

| Command | Platform | Result |
|---|---|---|
| `dotnet build IT.Network.slnx -c Release` | Windows | 0 warnings, 0 errors |
| `dotnet test --project tests/IT.Network.TestHarness.Tests -c Release --no-build` | Windows | 14 total, 13 passed, 1 skipped (native) |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` | Windows | 172 total, 133 passed, 0 failed, 39 skipped |
| CI run 49219290048 (`4981820`, includes `de9122a`; the de9122a run was cancelled by the push), all 6 jobs | ubuntu-24.04 x64/arm64, macos-15, windows-2025, native linux-x64/win-x64 | **Passed** |
| Launch `IT.Network.TestHarness.exe` for 8 s | Windows | Window "IT.Network Test Harness" opened and stayed running (launch smoke only; no interaction automated) |

New tests:
- A save/load round trip keeps the peer ID.
- A wrong passphrase gives `AuthenticationFailed` and leaves no identity loaded.
- The file does not contain the peer ID in plain text.
- Save without an identity or passphrase fails.
- Every algorithm has a provider line.
- Generating after dispose keeps no key.

Code review found one issue, now fixed. Closing the window during a background generate or load could store a new key in an already-disposed session, so its seed would never be cleared. `IdentitySession` now takes a lock, and a key that arrives after dispose is disposed immediately with `ObjectDisposedException`.

### Increment 7: BIP-39 recovery phrase (2026-12-15)
Owner decision 2026-12-13: BIP-39, 24 words.

**Design (no new cryptography):**
- Only the BIP-39 entropy ↔ mnemonic encoding is used: 256-bit entropy, an 8-bit SHA-256 checksum, 24 × 11-bit indices into the English wordlist.
- The entropy is exactly the 32-byte ML-DSA-87 identity seed.
- The BIP-39 PBKDF2 "mnemonic to seed" step and its passphrase are **not** used; they exist for BIP-32 wallets. A wallet phrase therefore restores an unrelated identity, and no extra passphrase is supported.

**API:**
- `RecoveryPhrase.Encode/Decode`
- `IdentityKey.ExportRecoveryPhrase()`
- `IdentityKey.FromRecoveryPhrase(phrase, crypto)`, which always uses the `mldsa87-sha512` suite.

**Decode rules:**
- At most 512 characters, ASCII only.
- Split on any whitespace; words match case-insensitively and must be full words (no 4-letter-prefix shortcut).
- Exactly 24 words, and the checksum must match.
- `FormatException` messages give positions or counts, never words.
- Intermediate bit and hash buffers and the decoded seed are zeroed. The returned phrase string cannot be wiped; the docs say never to log or display it in diagnostics.
- The harness does not display phrases.

**Wordlist:**
- `src/IT.Identity/Bip39/english.txt` from bitcoin/bips commit `ce1862ac6bcffa1dd20aad858380e51e66e949ea`. BIP-39 states "This BIP falls under the MIT License".
- Embedded as a resource (AOT-safe), 2048 words.
- SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` is checked at load; a mismatch throws.
- `.gitattributes` marks it `-text` so autocrlf checkouts keep the exact bytes. Attribution is in `src/IT.Identity/Bip39/NOTICE.md`.

**Vectors:** `tests/IT.Identity.Tests/Vectors/bip39-english-256.json` holds the 8 256-bit English entries from trezor/python-mnemonic `vectors.json` (MIT). Only entropy and mnemonic are used.

**Tests** (`RecoveryPhraseTests`, 17 cases):
- Encode and decode against the vectors.
- Whitespace and case normalisation.
- Rejection of wrong word counts, an unknown word, a non-ASCII word, 4-letter prefixes, over-length and empty input, and swapped words; no rejection message echoes a word.
- A wrong last word fails the checksum.
- Wrong entropy sizes.
- An identity round trip to the same peer ID and seed on the default and managed-only provider sets.
- A seed-vector peer ID match.
- Export after dispose.

`AotSmoke` gained a BIP-39 vector plus identity round-trip check.

**Evidence:**

| Check | Result |
|---|---|
| `dotnet build IT.Network.slnx -c Release` (Windows, SDK 10.0.405) | 0 warnings, 0 errors |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` (Windows CNG), 3 runs | 189 total, 150 passed, 39 skipped (native), 0 failed each run |
| WSL Ubuntu, OpenSSL 3.5 (`idtest.sh`) | Cryptography 25 total, 22 passed, 3 skipped; Identity 72/72 passed |
| WSL linux-x64 NativeAOT `AotSmoke` (locked restore, runtime 10.0.16) | All checks passed, including BIP-39; exit 0 |
| Code review (agent) | No significant issues (bit packing at the buffer end, line endings, leakage and vectors checked) |
| CI run 49353939109 (commit 8ce0490) | All 8 non-macOS jobs passed: managed ubuntu-24.04, ubuntu-24.04-arm, windows-2025; native linux-x64, win-x64; AOT smoke linux-x64, linux-arm64, win-x64 (BIP-39 check included). macOS-15 managed and osx-arm64 AOT were still queued (runner capacity): **not executed**, non-blocking |

**Failure seen and fixed:** the first full run had 1 failure. The test cut random words to 4-letter prefixes, which throws on 3-letter words such as "art". The test now uses a fixed reference phrase. This was a test bug only.

### Phase 3 gate assessment (2026-12-15)
| Gate item (`docs/phases/03.md`) | Status | Evidence |
|---|---|---|
| Known-answer and cross-provider tests | Met | Increment 1. Known-answer tests run for each provider. Cross-provider ML-DSA-87 and ML-KEM-1024 tests (platform ↔ BouncyCastle) ran on Windows CNG (local and windows-2025 CI) and WSL OpenSSL 3.5. They are skipped on Ubuntu 24.04 and macOS-15, which have no platform PQC |
| Deterministic recovery | Met | Seed → key → peer ID is deterministic (`IdentityKey.FromSeed`; key file reload test). Increment 7: BIP-39 24-word recovery phrase, 8 Trezor reference vectors, phrase → same peer ID on both provider sets, Windows CNG, WSL OpenSSL 3.5 and linux-x64 NativeAOT |
| Tamper and wrong-password rejection | Met | Increment 3 key file tests (bit-flip loop, wrong passphrase, content type, limits); harness wrong-passphrase test |
| Canonical encoding tests | Met | Increments 2 and 4: peer ID, delegation and revocation decode/encode round trips, plus trailing-data and non-canonical rejection |
| Delegation and revocation checks | Met | Increments 4 and 5: expiry, revocation, a wrong primary, tampering, a revoked device without a delegation |
| No public identity signing API | Met | `IdentityKey.Sign` is internal; only domain-separated delegation and revocation issuers sign |
| Unresolved format choices documented before freezing | **Met (owner decision 2026-12-13)**: v1 frozen for suite ID and fingerprint, key file layout and limits, content-type naming, delegation record and context, revocation record and context. Trust API semantics and provider strategy option A remain proposals until the Phase 4 gate. Frozen means stable, not security-reviewed; an independent review stays a release gate | Increment sections above document every layout, context and limit |

**Gate result: PASSED (2026-12-15, after increment 7).** Every gate item is met. Carried forward, not blocking this gate:
- Trust API semantics and provider strategy option A are frozen at the Phase 4 gate (owner decision).
- An independent security review of the frozen formats remains a release gate.
- macOS NativeAOT evidence is pending runner capacity; the macOS jobs are non-blocking.

### Next action
- Phase 3 is complete. Phase 4 (secure sessions) starts only after the owner confirms.

## Phase 4: Secure sessions

### Step 1: protocol selection evidence (2026-12-14)
Started after owner confirmation ("please start phase 4"). No production code has been written: `docs/03-security.md` requires an established, reviewed implementation, so the first step is selection.

Full evidence, sources and probe results are in `docs/evidence/phase4-protocol-selection.md`. The reproducible probes are in `docs/evidence/phase4-protocol-probes/`; they are standalone, not in the solution, and not built by CI.

**Commands** (WSL Ubuntu 26.04.1, OpenSSL 3.5.5, .NET 10.0.16):
- `bash docs/evidence/phase4-protocol-probes/openssl-mldsa-groups.sh`
- `bash docs/evidence/phase4-protocol-probes/sslstream-openssl-groups.sh`
- `bash docs/evidence/phase4-protocol-probes/bc-openssl-interop.sh`

On Windows: `dotnet run -c Release` in `sslstreamprobe` and in `bcprobe`.

**Key findings:**
- No standard TLS group pairs X25519 with ML-KEM-1024. RFC 10024's only ML-KEM-1024 hybrid is `SecP384r1MLKEM1024`.
- Windows SChannel (build 26300) rejects ML-DSA TLS authentication ("The function requested is not supported"). Platform `SslStream` is therefore not viable.
- .NET `SslStream` on Linux does mutual ML-DSA-87 TLS 1.3, but it does not offer `SecP384r1MLKEM1024` by default. It can only be forced through the process-wide `OPENSSL_CONF`.
- BouncyCastle C# 2.7.0 TLS 1.3 does mutual ML-DSA-87 with `SecP384r1MLKEM1024` only:
  - in-process on Windows (JIT) and in linux-x64 NativeAOT;
  - interoperating with OpenSSL 3.5.5 in both directions;
  - rejecting a client that offers only `X25519MLKEM768`.
- The ML-DSA TLS codepoint (`mldsa87` 0x0906) is still an IETF draft (-06).
- TLS 1.3 KeyUpdate is symmetric only. A fresh hybrid establishment requires a new full handshake.

**Not executed:**
- macOS.
- Windows NativeAOT (no local MSVC).
- arm64 for the BC probe.

**Probe failures:** the first BC-client→OpenSSL run failed, and a later run hung. Both were script bugs (stdin EOF made `s_server` exit early; process cleanup); they are fixed and re-run.

**Blocked: owner decisions required** (architectural; asked one at a time):
1. Use P-384 (`SecP384r1MLKEM1024`) as the classical half instead of the proposed X25519.
2. Implementation:
   - A: BouncyCastle C# TLS 1.3 (recommended).
   - B: bundled OpenSSL 3.5 through our own interop.
   - Or stop Phase 4.
3. Rekey model: KeyUpdate plus periodic new full handshakes, with resumption disabled.

**CI:** run 49361948193 (commit b20dd22) passed all 8 non-macOS jobs. The macOS jobs were queued (non-blocking). The probes are not built by CI.

**Recommendations (provisional, not approved; the owner was unavailable when asked):**
1. P-384 (`SecP384r1MLKEM1024`).
2. Option A, BouncyCastle C# TLS 1.3. Keep `ISecureSessionProvider` pluggable, use OpenSSL as the interoperability test oracle, and add our own focused review of the BC TLS PQC paths.
3. KeyUpdate plus periodic new full handshakes, with resumption disabled.

No implementation starts until the owner decides.

**Owner decisions (2026-12-14):** these supersede the provisional recommendations above.
1. Hybrid key exchange: **P-384**, using `SecP384r1MLKEM1024` (RFC 10024), instead of the proposed X25519.
2. Implementation: **A, BouncyCastle C# TLS 1.3** (2.7.0). `ISecureSessionProvider` stays pluggable. OpenSSL is the interoperability test oracle, and our own focused review of the BC TLS PQC paths is required.
3. Rekey: **two-tier**.
   - TLS 1.3 KeyUpdate for symmetric rekeying.
   - Periodic new full handshakes, with resumption disabled, for fresh hybrid establishment.
   - The session layer keeps one uninterrupted logical stream across handshakes.
   - Thresholds remain proposals until validated against protocol limits.

**Next:** design the secure-session increment plan and peer binding. The certificate key must match the peer ID fingerprint. Then implement in reviewable increments.

### Increment 1: session API and BouncyCastle TLS 1.3 provider (2026-12-15)
Implements decisions 1–3 above. Started on the owner instruction "proceed with phase 4", in autopilot mode.

**Added:**
- `IT.Network.Security` public API:
  - `ISecureSessionProvider`, with `ConnectAsync(transport, localIdentity, expectedPeer, options, ct)` and `AcceptAsync`.
  - `SecureSession : Stream`. It owns the transport and exposes `Peer` (`AuthenticatedPeer`), `Trust`, `Parameters` and `IsInitiator`.
  - `SecureSessionOptions`:
    - trust provider (default `PeerTrustProviders.Open`) and contact name;
    - handshake timeout, 30 s;
    - maximum handshake bytes, 256 KiB;
    - maximum post-handshake control bytes, 256 KiB (minimum 64 KiB: one maximum-size record plus a read buffer).
  - `SecureSessionException` (an `IOException`) with a `SecureSessionError` code.
- `TlsSecureSessionProvider`: BouncyCastle 2.7.0 TLS 1.3 in non-blocking mode (`OfferInput`/`ReadOutput`). It is limited to:
  - group `SecP384r1MLKEM1024` only;
  - `TLS_AES_256_GCM_SHA384` only;
  - mutual `mldsa87` only;
  - ALPN `itnet/1`;
  - no resumption (`GetSessionToResume` returns null);
  - TLS 1.2 or lower is rejected.

  Additional protections:
  - The negotiated version, suite, group and ALPN are re-checked after the handshake.
  - Concurrent handshakes are limited (default 64, fail-fast); excess attempts get `TooManyHandshakes`.
  - Handshake failures, data failures and truncation (EOF without `close_notify`) are sticky session errors.
- `IdentityKey.SignTls13CertificateVerify` (internal; `InternalsVisibleTo IT.Network.Security`). It signs only a well-formed TLS 1.3 CertificateVerify input: 64 × 0x20, the client or server label, 0x00, and a 32/48/64-byte transcript hash. It uses the empty ML-DSA context, which cannot equal any non-empty identity signing domain. The Phase 3 "no public signing API" check is unchanged.
- New test project `tests/IT.Network.Security.Tests` (22 tests). There is also one new Identity test, and the AotSmoke app gained a secure-session check.

**Design decisions (autopilot assumptions; the owner may revise):**
1. **Certificate key = the device identity ML-DSA-87 key.**
   - A minimal X.509 certificate carries the identity public key. It is signed by a throwaway ML-DSA-87 issuer key, so the identity key never signs arbitrary DER.
   - There is no chain validation. The peer is authenticated by the TLS CertificateVerify, and the certificate key is pinned by peer ID: the initiator compares it with `expectedPeer`, and the responder derives `Peer` from it.
   - Peer certificates must contain exactly one certificate whose SPKI is `id-ml-dsa-87`, has no parameters, and holds a 2592-byte key.
2. **ALPN `itnet/1`** identifies the session wire protocol version.
3. **The initiator checks the server identity before disclosing its own certificate.** On a mismatch it aborts with `bad_certificate` and reports `PeerIdentityMismatch`. TLS 1.3 encrypts both certificates. The responder identity is visible to any active initiator; the initiator identity is visible only to the authenticated expected responder. This must be documented in the threat model.
4. **Delegations are not exchanged yet.** `AuthenticatedPeer.Delegation` is null, and trust is evaluated on the device key. A delegation exchange inside the session is a protocol addition and needs an owner decision.
5. **The transport input is a plain `Stream`.** No Abstractions contract was added (Decision 12 remains deferred).

**BouncyCastle behaviors observed** (they affect limits and tests):
- A single handshake message is capped at 32 KiB. Larger claims fail with `internal_error` before our byte limit triggers.
- A TLS 1.3 client completes before the server checks its certificate. The responder enforces `certificate_required`, so the initiator sees the failure only on its next read.
- BC automatically sends KeyUpdate at 2^20 records per direction. A manual KeyUpdate requires subclassing the protocol and calling the protected `Send13KeyUpdate`.

**Tests (`IT.Network.Security.Tests`):**
- Mutual authentication: parameters and a 200 KB echo, then a clean close.
- Wrong expected peer: the initiator gets `PeerIdentityMismatch`; the responder gets `bad_certificate`.
- The responder rejects clients that offer only X25519, P-256, P-384, X25519MLKEM768 or SecP256r1MLKEM768, and rejects TLS 1.2.
- The initiator rejects a server that offers only X25519MLKEM768.
- A client certificate is required.
- Plaintext garbage and a non-TLS responder are rejected.
- A truncated handshake is rejected.
- An oversized handshake gives `HandshakeFailed` (BC cap) or `LimitExceeded` (our limit).
- Handshake timeout.
- Concurrency limit, including slot release.
- Rejection by the trust provider. The initiator, whose TLS 1.3 handshake has already completed, must see an error and never a clean end of stream.
- A replayed initiator flight is rejected (fresh randomness, no resumption).
- Post-handshake truncation gives `Truncated`.
- A tampered record gives a sticky `SessionFailed`.

| Check | Result |
|---|---|
| `dotnet build IT.Network.slnx -c Release` (Windows, SDK 10.0.405) | 0 warnings, 0 errors |
| `dotnet test --project tests/IT.Network.Security.Tests -c Release --no-build` (Windows), 3 runs after the review fixes | 22/22 passed each run |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` (Windows) | 212 total, 173 passed, 39 skipped (native), 0 failed |
| WSL Ubuntu 26.04, OpenSSL 3.5 (`dotnet test` per project) | Identity 73/73, Security 22/22, Architecture 4/4 passed (after the review fixes) |
| WSL linux-x64 NativeAOT `AotSmoke` (locked restore, runtime 10.0.16) | No trim or AOT warnings. All checks passed, including "Secure session: TLS 1.3 SecP384r1MLKEM1024 + mutual ML-DSA-87 over loopback TCP"; exit 0 |
| Code review (agent) | Two issues found and fixed. (1) A peer rejected after the handshake received `close_notify`. Because the TLS 1.3 initiator completes first, it saw a clean end of stream instead of an error. Now no `close_notify` is sent on abort, so the peer sees `Truncated`. A mutation run (restoring `close_notify`) confirmed that the strengthened test fails. (2) The `MaxControlBytes` minimum of 16 KiB was below one full record (16406 bytes) plus a read buffer, so legitimate data could raise `LimitExceeded`. The minimum is now 64 KiB, with a test |
| CI run 49383041946 (commit c811528) | All 8 non-macOS jobs passed: managed ubuntu-24.04, ubuntu-24.04-arm, windows-2025; native linux-x64, win-x64; AOT smoke linux-x64, linux-arm64, win-x64 (the secure-session check now also runs as win-x64 and linux-arm64 NativeAOT). macOS-15 managed and osx-arm64 AOT were queued: **not executed**, non-blocking |

**Failures during development** (fixed):
- The test BC client lacked the AES-256 suite ("No selectable cipher suite").
- The concurrency test used the limited provider for both sides.
- A 16 MiB oversize claim hits the 32 KiB BC cap instead of our limit, so it was split into two cases.
- Build errors: CS9113, a missing using, CA2022.

**Pending for the Phase 4 gate** (not implemented; nothing simulates them):
- OpenSSL interoperability tests through the provider, including confirming that no session tickets or 0-RTT are accepted.
- Rate limits and temporary blocking of abusive endpoints.
- Two-tier rekey:
  - manual or threshold KeyUpdate;
  - a periodic new full handshake under one logical stream. The mechanism needs an owner decision.
- Delegation exchange (owner decision).
- Harness display of session parameters and trust.
- macOS NativeAOT (Windows and linux-arm64 NativeAOT passed in CI).
- A focused review of the BC TLS PQC paths (owner decision 2).

### Increment 2: rekey, admission limits, OpenSSL interop, BC review, harness (2026-12-15)
Started on the owner instruction "finish all of phase 4 if you can, unless you need my input" (autopilot).

**Added:**
- **Symmetric rekey (tier 1)** with TLS 1.3 KeyUpdate:
  - `RekeyingClientProtocol` / `RekeyingServerProtocol` override BC's protected `Send13KeyUpdate`/`Receive13KeyUpdate` (2.7.0 source) to count updates and request one on demand.
  - Each side rekeys its own sending keys with `update_requested`, before a write, when the bytes sent under the current keys would exceed `SecureSessionOptions.SymmetricRekeyBytes` (default 1 GiB, 64 KiB–16 GiB) or `SymmetricRekeyInterval` (default 15 min) has elapsed with data sent. Idle sessions do not rekey.
  - `SecureSession.UpdateKeysAsync`, `KeyUpdatesSent` and `KeyUpdatesReceived`.
  - All KeyUpdate sends (ours, BC's automatic one at 2^20 records, and responses) run under the session write lock, because BC's `Send13KeyUpdate` does not take the record lock.
- **Handshake admission limits** (`HandshakeLimits`, passed to `new TlsSecureSessionProvider(limits, timeProvider)`). Defaults:

  | Limit | Default |
  |---|---|
  | `MaxConcurrentHandshakes` (both directions) | 64 |
  | `MaxInboundHandshakesPerSecond` (token bucket, burst = rate) | 50 |
  | `MaxEndpointHandshakesPerMinute` | 30 |
  | `EndpointFailuresBeforeBlock` (consecutive) | 5 |
  | `EndpointBlockDuration` | 5 min |
  | `MaxTrackedEndpoints` (fails closed when full) | 10,000 |

  - Rate limits and blocking apply to inbound handshakes only, keyed by `SecureSessionOptions.RemoteEndpoint` (an unauthenticated, caller-chosen key; documented to exclude the port). Refusals are `RateLimited` or `EndpointBlocked`, made before any handshake work.
  - Failures counted: handshake failure, identity mismatch, trust rejection, timeout, limit exceeded. Not counted: caller cancellation. A success resets the count.
- **External PSKs explicitly disabled** on both sides (`GetExternalPsks`/`GetExternalPsk` return null), in addition to no session resumption.
- **OpenSSL interop tests** (`OpenSslInteropTests`, 7 cases). Opt-in: `ITNET_OPENSSL` (default `openssl` on PATH, must be 3.5+). They skip when unavailable unless `ITNET_REQUIRE_OPENSSL=1`. Cases:
  - our initiator → `openssl s_server` (only `SecP384r1MLKEM1024` + `mldsa87`, client certificate requested), with KeyUpdate in both directions;
  - `openssl s_client` → our responder, with an s_client `K` KeyUpdate. The `-msg` trace confirms the group, `mldsa87`, ALPN `itnet/1`, and **no NewSessionTicket** (so no resumption or 0-RTT);
  - our responder rejects s_client offering only `X25519MLKEM768`, only classical `X25519:secp384r1`, or `-tls1_2`;
  - our initiator rejects an s_server without the hybrid group, and an s_server whose ML-DSA-87 key is not the expected peer ID.
  - The OpenSSL key's peer ID is derived from its SubjectPublicKeyInfo, so the pinning is real.
- **BC TLS PQC path review:** `docs/evidence/phase4-bc-tls-review.md`. It records protocol versions and codepoints, the BC 2.7.0 commit, findings and mitigations, and leakage notes.
- **Harness:**
  - A "Post-quantum secure session" option for Listen and Connect runs `TlsSecureSessionProvider` over real HyperDHT streams, using a copy of the harness ML-DSA-87 identity. Connect requires the expected remote peer ID.
  - A secure listener never exposes raw streams: a raw client is refused and logged.
  - Each connection is labeled `[PQC]` or `[RAW CLASSICAL]`. The selected connection shows the live protocol, group, signature scheme, cipher suite, ALPN, provider, peer ID, trust level and reason, delegation (none), and key update counts.
  - "Rekey selected" sends a KeyUpdate. Key update changes are logged as rekey events.
  - The panel states what is unavailable: tier-2 rekey, delegation exchange, migration, discovery, swarms, multiplexing, relay.
- AotSmoke secure-session check now includes a KeyUpdate.

**Design decisions (autopilot assumptions; the owner may revise):**
1. The `HandshakeLimits` defaults above, and rate limits on inbound handshakes only. The concurrency limit applies to both directions.
2. The per-endpoint key is supplied by the caller (Security does not know the transport). The harness uses the remote IP address without the port.
3. Symmetric rekey thresholds are the docs/03 proposals (15 min / 1 GiB). They sit far below the RFC 8446 AES-256-GCM limit (2^24.5 full records ≈ 400 GiB), and below BC's automatic 2^20-record update.

**Tests:**
- `RekeyAndAdmissionTests` (9 tests):
  - the byte threshold gives 15 updates for 1 MiB at 64 KiB, applied by the peer;
  - the interval rekeys only when data was sent;
  - manual updates in both directions, and after dispose;
  - options validation;
  - the global inbound rate limit (outbound is not limited);
  - the per-endpoint 1-minute window;
  - consecutive-failure blocking: a success resets the count, and the block expires;
  - trust rejection counts as a failure, caller cancellation does not;
  - bounded tracking fails closed until entries expire.

  These use a manual `TimeProvider`.
- `OpenSslInteropTests` (7, above).
- Harness `SecureListenerOnlyAdmitsAuthenticatedPostQuantumSessions` (real local HyperDHT nodes; native required):
  - a wrong expected peer ID gives `PeerIdentityMismatch`;
  - a raw client is refused by the secure listener and never becomes a connection;
  - a secure session authenticates both peer IDs, shows `SecP384r1MLKEM1024`/`mldsa87`, and carries data after a KeyUpdate that the peer received;
  - rekeying a raw connection is refused.

| Check | Result |
|---|---|
| `dotnet build IT.Network.slnx -c Release` (Windows, SDK 10.0.405) | 0 warnings, 0 errors |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` (Windows) | 229 total, 182 passed, 47 skipped, 0 failed. Skips: 40 native unavailable locally (39 previous + the new harness test) and 7 OpenSSL interop (no OpenSSL 3.5 on this Windows host) |
| WSL Ubuntu 26.04, OpenSSL 3.5.5, `ITNET_REQUIRE_OPENSSL=1`, per project | Identity 73/73, Security 38/38 (OpenSSL interop executed, not skipped), Architecture 4/4 passed |
| WSL harness tests with native `linux-x64` and `ITNET_REQUIRE_NATIVE=1`, 3 runs after the review fixes | 15/15 passed each run |
| WSL linux-x64 NativeAOT `AotSmoke` | All checks passed, including "Secure session: TLS 1.3 SecP384r1MLKEM1024 + mutual ML-DSA-87 + KeyUpdate over loopback TCP"; exit 0 |
| Code review (agent) | Core rekey and admission code: no issues; evidence-doc claims checked against BC 2.7.0. Two harness issues, both fixed. (1) The harness keyed limits on IP **and port**, so a remote node could vary its source port to evade per-endpoint limits. It now uses the IP address only, and the `RemoteEndpoint` docs say so. (2) Stopping a secure listener did not cancel in-flight handshakes. They could use the disposed identity copy (counted as the peer's failure), or add a connection after "Stopped listening". The listener now has its own cancellation, cancels and awaits pending handshakes before disposing the identity, and disposes sessions that complete after cancellation |
| CI run 49384314030 (commit 31958e4) | **Failed** on managed ubuntu-24.04-arm: `Oversized_handshake_is_refused(32767, 16384)` threw `ObjectDisposedException`. The test disposed the client stream while its attacker writer task was still writing, and the writer only tolerated `IOException`. This is a test race; the server correctly refused the handshake. The other 7 non-macOS jobs passed, and macos-15 managed and osx-arm64 AOT also passed (non-blocking). OpenSSL interop skipped in CI (Ubuntu has OpenSSL 3.0). The writer now also tolerates `ObjectDisposedException`; Windows `TlsSecureSessionTests` 22/22 |
| CI run 49400970648 (commit 93eca1b) | **Failed** on managed windows-2025. The runner has OpenSSL 3.5+ on PATH, so the OpenSSL interop tests ran on Windows for the first time: 5 passed and 2 failed with `HandshakeTimeout` (`Provider_initiator_rejects_openssl_server_without_the_hybrid_group`, `Provider_initiator_rejects_an_openssl_server_with_an_unexpected_identity`). The 2 failing tests were the only ones starting `s_server` without `-rev`; in its interactive mode, piped stdin on Windows stops `s_server` from completing these handshakes. The provider was not at fault. The other 7 non-macOS jobs passed, including ubuntu-24.04-arm with the race fix |
| Interop fix: `-rev` on both rejection servers, verified on Windows with conda-forge OpenSSL 3.5.10 (portable, with an empty `OPENSSL_CONF`) and `ITNET_REQUIRE_OPENSSL=1` | Before the fix: the same 2 tests failed locally with `HandshakeTimeout` (reproduced). After: 7/7 passed in 3 runs. WSL OpenSSL 3.5.5: 7/7 passed |
| CI run 49402876699 (commit 9ada231) | **All 8 non-macOS jobs passed.** windows-2025 executed OpenSSL interop 7/7 passed (TRX checked); the race-fixed TLS tests passed on ubuntu-24.04-arm. macos-15 managed also passed; osx-arm64 AOT was queued: not executed, non-blocking |

**Failures during development** (fixed):
- The interop tests initially had no per-test timeout and hung. `s_client` drops the rest of a stdin chunk after a `K` command, so the next line was lost. The test now waits for `KEYUPDATE` before sending more data, and a 60 s per-test timeout was added.
- A harness assertion expected "ML-DSA-87", but the reported scheme name is `mldsa87`.
- A missing `using IT.Cryptography`.

### Phase 4 gate assessment (2026-12-15)
| Gate requirement | Status | Evidence |
|---|---|---|
| Review evidence and protocol versions documented | Met | `docs/evidence/phase4-protocol-selection.md`, `docs/evidence/phase4-bc-tls-review.md` (source review of the pinned dependency; not an independent third-party audit) |
| Mutual PQC identity authentication | Met | Mutual `mldsa87` with certificate key pinned to peer ID; in-process tests, OpenSSL interop in both directions, harness over HyperDHT, NativeAOT |
| Hybrid establishment | Met | `SecP384r1MLKEM1024` only; verified via OpenSSL `Negotiated TLS1.3 group` and the provider's post-handshake re-check |
| Wrong identity, replay, downgrade, malformed handshake, limits tests | Met | Increment 1 tests, plus OpenSSL wrong-identity and downgrade cases, admission, rate and blocking tests |
| Raw legacy cannot enter secure APIs | Met | Plaintext and non-TLS peers are rejected; a raw HyperDHT client is refused by the secure listener; `SecureSession` is only created by a completed handshake; Security has no HyperDHT dependency (architecture tests) |
| Work item "rekey": two-tier (owner decision 3) | **Met for Phase 4 (tier 2 deferred by owner decision 2026-12-14)** | Tier 1 (KeyUpdate) done. Tier 2 (a periodic fresh full hybrid handshake under one uninterrupted logical stream) is **not implemented**. TLS 1.3 has no renegotiation, so it needs a session-layer splice or framing mechanism. That overlaps with migration and resumption (docs/04: Network owns migration). This is an architectural choice. **Owner decision (option a):** tier 2 is deferred to the migration/resumption phase and built there as one shared mechanism that splices a new session under a logical stream. Until then, sessions rekey with KeyUpdate only; nothing claims or simulates tier 2 |
| Delegation exchange inside sessions | **Deferred (owner decision 2026-12-14)** | Phase 4 authenticates root ML-DSA-87 identities only. `AuthenticatedPeer.Delegation` is always null and trust is evaluated on the presented key. Delegation exchange is deferred until the delegation format is frozen |
| Platforms | Partial | Windows, Linux x64, NativeAOT win-x64, linux-x64, linux-arm64 (CI). macos-15 managed tests passed in CI runs 49384314030 and 49402876699 (non-blocking). osx-arm64 NativeAOT: **not executed** (runner queue) |

**Gate: passed (2026-12-14)**, with the owner-approved deferrals above (tier-2 rekey and delegation exchange). Evidence: CI run 49402876699 and the local runs above.

**Owner decisions 2026-12-14:**
1. Tier-2 rekey: option (a), deferred to the migration/resumption phase as a shared session-splice mechanism. Options (b), designing session framing now, and (c), a lifetime/byte cap that forces reconnect, were not chosen.
2. Delegation exchange: deferred; root identities only in Phase 4.
3. Autopilot defaults accepted:
   - `HandshakeLimits`: 64 concurrent, 50/s inbound, 30 per endpoint per minute, 5 failures → 5-minute block, 10,000 tracked endpoints.
   - Limits apply to inbound handshakes only, and the per-endpoint key is the IP address.
   - KeyUpdate after 15 minutes or 1 GiB.

## Phase 5: Discovery and swarms

Owner decisions 2026-12-14 (see "Owner decisions" below): contact record v1 and topic derivation v1 are **frozen**; the swarm defaults, `ConnectToAnyPeerAsync` and the deferrals are approved.

### Work completed (2026-12-15; commits 3ae0144, 2d48c89, 657a768, 4caee0b, 628fdf5, bd78efe)
| Item | Result |
|---|---|
| Contracts (`IT.Network.Abstractions`) | `DiscoveryTopic` (32 bytes), `TransportAddress` (scheme plus opaque value, bounded), `IPeerTransport` (listen/accept/connect/announce/unannounce/lookup) and `TransportConnection` |
| Signed contact records (`IT.Identity.ContactRecord`, v1 frozen) | `"ITNETCON"`, version 1, ML-DSA-87 public key, u64 sequence, issued/expires (Unix seconds), at most 16 addresses, signature under a dedicated `SigningDomain.ContactRecord`. Lifetime at most 30 days. Strict canonical decode; the signature, peer-ID binding, expiry and clock skew are verified. Each record is about 7.3 KB, too large for a DHT record (docs/04) |
| `ContactRecordStore` (local cache) | Bounded. Rejects forged, expired, wrong-peer, stale (lower or equal sequence) and conflicting (same sequence, different content) records. It keeps sequence high-water marks after removal or eviction, so a removed record cannot be rolled back |
| Topic derivation (`DiscoveryTopics`, v1 frozen) | public(name) = SHA-512("IT.Network public topic v1" ‖ 0x00 ‖ UTF-8 name)[..32]; private(secret 32–1024 bytes) = HKDF-SHA512(ikm = secret, salt = empty, info = "IT.Network private topic v1", 32); peer(peerId) = SHA-512("IT.Network peer topic v1" ‖ 0x00 ‖ peer ID text)[..32]. Vectors were computed independently in Python: `docs/evidence/phase5-topic-vectors.md` |
| Resolvers (`IT.Network.Discovery`) | `IPeerResolver`: `ContactRecordPeerResolver` (local cache), `DhtPeerResolver` (peer topic lookup; returns unverified candidates), `CompositePeerResolver`. Discovery is not authentication: every candidate is pinned by the PQC handshake |
| Unpinned PQC connect (`ISecureSessionProvider.ConnectToAnyPeerAsync`) | Used for topic peers whose identity is not known beforehand. The handshake is still mutual ML-DSA-87 with hybrid `SecP384r1MLKEM1024`, and the trust provider decides. The local certificate is disclosed to whoever answers |
| `PeerSwarm` (`IT.Network.Swarm`, managed C#) | Join/leave/refresh. Client, Server or Both mode per topic. Multiple topics share connections. One admitted connection per identity: on a race, both sides keep the connection initiated by the lower peer ID. Exponential backoff with jitter. Limits on peers, dials, pending dials and inbound handshakes. Ban and allow lists. `ISwarmPeerPolicy` selection/reputation hooks. A same-identity address is blocked as self. `ConnectToPeerAsync` connects via resolvers, pinned. `AnnounceSelfAsync` announces the peer topic |
| `HyperDhtPeerTransport` | `IPeerTransport` over the native HyperDHT (classical Noise underneath; the swarm always adds the PQC session). Does not own the node or the key |
| Harness | Swarm section: start the swarm with the loaded identity and its own HyperDHT transport key; join/leave public or private topics (generate a secret); announce and connect by peer ID; admitted-peer list labelled `[PQC]` with group, signature scheme and cipher; send and disconnect. Secrets are never logged. The swarm stops before its node |
| JS oracle | `tests/interop/hyperswarm-4.17.2` (pinned, `package-lock.json`, resolves hyperdht 6.37.0), `tests/interop/swarm-oracle.js`. Node.js is a test oracle only. CI installs `hyperswarm-*` with `npm ci --ignore-scripts` |

### Swarm defaults (approved 2026-12-14)
`MaxPeers` 64, `MaxConcurrentDials` 8, `MaxPendingDials` 64, `MaxConcurrentInboundHandshakes` 16, `DialTimeout` 30 s, `RefreshInterval` 5 min (HyperDHT announcements expire after about 20 min), backoff 1 s doubling to 5 min, jitter 0.25 (jitter only shortens the delay), `MaxTrackedAddresses` 4096, `MaxLookupResults` 256. Leaving a topic keeps existing connections. Inbound peers carry no topic.

### Commands and results
| Command / platform | Result |
|---|---|
| `dotnet build IT.Network.slnx -c Release` (win-x64, warnings as errors) | Success, 0 warnings |
| `dotnet test --solution IT.Network.slnx -c Release --no-build` (win-x64; no native asset or OpenSSL locally) | total 275: **223 passed, 0 failed, 52 skipped** (native and OpenSSL tests skip by design) |
| `IT.Network.Discovery.Tests` (win-x64) | 19/19 passed: topic vectors, secret bounds, store rejection of forged/expired/stale/conflicting records, high-water marks after eviction, resolvers |
| `IT.Identity.Tests` (win-x64) | 78/78 passed, including `ContactRecordTests` (round trip, tamper, truncation, non-canonical, limits, wrong domain) |
| `IT.Network.Swarm.Tests` (win-x64; in-memory transport over loopback TCP, real TLS PQC sessions) | 15/15 passed, run 3 times after the review fix. Covers: public discovery; private secret mismatch; simultaneous-dial convergence (5 rounds); exponential backoff on a manual clock; legacy raw peers never admitted (inbound and outbound); same identity on another device blocked as self; ban/allow lists; `MaxPeers` and policy hooks; trust rejection; leave keeps connections; dropping Server mode withdraws the announcement; `ConnectToPeerAsync` via contact records with an impostor address first; DHT resolver; disconnect events and dispose; invalid options |
| `IT.Network.Security.Tests` (win-x64) | 40 total, 0 failed, 7 skipped (OpenSSL interop; it passed in WSL and CI in Phase 4). New: unpinned connect admits the trusted peer and reports its identity; trust rejection still applies |
| WSL Ubuntu linux-x64, `ITNET_REQUIRE_NATIVE=1 ITNET_REQUIRE_INTEROP=1 dotnet test --project tests/IT.HyperDHT.Tests` (Node v24 at /opt/node; `npm ci` for hyperdht 6.29.1, 6.37.0, hyperswarm 4.17.2) | **32/32 passed, 0 skipped, 3 consecutive runs**. New `SwarmTests` (4): native private-topic discovery with PQC admission and a wrong-secret swarm that finds nothing; peer-topic resolution; a JS Hyperswarm server found by raw `LookupAsync` and dialed over classical Noise but never admitted; a JS Hyperswarm client finds the native swarm, connects, and is rejected |
| WSL linux-x64, `ITNET_REQUIRE_NATIVE=1 dotnet test --project tests/IT.Network.TestHarness.Tests` | **17/17 passed, 3 consecutive runs**; includes the new native `SwarmSessionTests` (two harness nodes join a private topic, admit each other as `[PQC]`, exchange a message, stop with the node; the secret never appears in logs) |
| Code review (agent) of `5cac273..HEAD` | 1 finding, fixed in bd78efe: rejoining a topic in Client mode left the announcement on the DHT, and leave/dispose skipped the withdrawal. A regression test was added |
| CI run 49421335577 (`bd78efe`), all 10 jobs | **Success.** Native linux-x64 and win-x64 jobs: native smoke 16/16, `IT.HyperDHT.Tests` **32/32, 0 skipped** (includes the 4 swarm and Hyperswarm 4.17.2 interop tests), harness 17/17, Security 30/30 with OpenSSL. Managed ubuntu-24.04 x64/arm64 and windows-2025 passed; macos-15 managed and osx-arm64 AOT passed (non-blocking); NativeAOT linux-x64, linux-arm64 and win-x64 passed |

### Known limitations (not hidden)
- **Transient admission on the responder (TLS 1.3).** Trust is evaluated after the handshake completes. When the dialer rejects or bans the responder, the responder has already completed its side. It briefly admits the dialer and raises `PeerConnected`, and the session ends at the responder's first read. Close detection relies on reading: the harness reads every peer, and the Phase 6 mux read loop will do this for applications. Fixing it at the source means evaluating trust inside the TLS certificate callback, which changes the Phase 4 layer (owner question 6).
- **Local discovery** currently means a loopback or LAN HyperDHT testnet (local bootstrapper or custom bootstrap nodes) plus the local `ContactRecordStore` cache. **LAN multicast (mDNS) discovery is not implemented** (owner question 2).
- **Contact records are not served over the network.** docs/04 says to "use the DHT to locate peers serving signed records". Today, records come from direct exchange (the application imports them) and the DHT peer topic returns unverified candidates that the PQC handshake pins. A record-serving protocol over the secure session needs session multiplexing (Phase 6) (owner question 3).
- Topics, announcements, transport addresses and IPs are visible to the DHT; anyone holding a topic can dial, and the trust provider decides (docs/04: no group encryption).
- macOS: native tests are not run (only linux-x64 and win-x64 are claimed for native); macOS managed tests passed in CI (non-blocking).

### Phase 5 gate assessment
| Gate requirement | Status | Evidence |
|---|---|---|
| Public discovery | Met | In-memory and native (WSL) tests; harness |
| Private discovery | Met | HKDF-derived topics with vectors; secret-mismatch tests (in-memory and native) |
| Local discovery | Met as a loopback/LAN DHT plus the local record cache (owner decision 2026-12-14); mDNS deferred | Owner decision 2 |
| Secret mismatch, stale/forged records, duplicate peers, backoff tests | Met | Discovery, Identity and Swarm test suites above |
| Raw JS discovery interop | Met (linux-x64 WSL and CI; win-x64 CI) | Hyperswarm 4.17.2 in both directions, raw lookup and connect; never admitted |
| High-level peers require PQC | Met | Every admission completes the mutual ML-DSA-87 / `SecP384r1MLKEM1024` session; legacy and raw peers are rejected (tests) |

**Gate: passed (2026-12-14)** with the owner decisions below. No mandatory PQC or license requirement was waived.

### Owner decisions (2026-12-14)
All six recommendations were accepted:
1. Contact record v1 and topic derivation v1: **frozen**.
2. Local discovery: a loopback/LAN DHT plus the local record cache satisfies the gate; LAN multicast (mDNS) is deferred to a later phase.
3. Serving signed records over the network: deferred to Phase 6 (multiplexed sessions).
4. `ConnectToAnyPeerAsync` (unpinned PQC connect; the local certificate is disclosed to the responder): approved.
5. Swarm defaults and backoff as listed above: approved.
6. TLS 1.3 transient responder admission: accepted. Sessions close on read, and the Phase 6 mux read loop must read every session; trust stays out of the certificate callback.

### Owner questions (as asked)
1. Freeze contact record v1 and topic derivation v1 as specified above?
2. Local discovery: accept a loopback/LAN DHT plus the local cache for this gate, or require LAN multicast (mDNS) in Phase 5?
3. Defer serving signed records over the network to Phase 6 (multiplexed sessions)?
4. Approve the `ConnectToAnyPeerAsync` API (unpinned PQC connect; discloses the local certificate to the responder)?
5. Approve the swarm defaults and backoff listed above?
6. Accept the TLS 1.3 transient responder admission (closed on first read), or move trust evaluation into the certificate callback now?

---

## Phase 6: Multiplexing

### Work completed (2026-12-15; commits 2d335a9, f8ec9ee, 774cea5, c0ebd4c, b3ab82e, b7a3f55, 42dabaf, 7b54dfb)
| Item | Result |
|---|---|
| Framing and Protomux wire (`IT.Network.Multiplexing`) | Each Protomux message is a uint24-LE length-prefixed frame (as secret-stream frames it), empty frames ignored, bounded by `MaxFrameBytes`. Channel 0 control messages follow Protomux 3.13.1: 0 batch (decoded, never sent), 1 open (uint local id, string protocol, optional buffer id, raw handshake), 2 reject (uint id), 3 close (uint id). Channel messages are uint id, uint type, raw payload. Compact encoding is strict: canonical integers only, valid UTF-8, bounded strings |
| `Multiplexer` | The public constructor takes a `SecureSession` only, so a legacy or raw stream cannot be multiplexed by type (an internal raw constructor exists for fixture interop tests). The read loop always reads, so a session the peer rejected ends the multiplexer promptly (Phase 5 carry-forward). Same-protocol/id opens pair like Protomux (including simultaneous opens). Limits: local and remote channels, pending-open backlog, protocol name, channel id, handshake and frame sizes, per-channel receive queue (bytes and messages), send and control queues. Peer violations fail the multiplexer with `MultiplexerException(ProtocolViolation or LimitExceeded)`; unknown channels, types and control messages are ignored like Protomux |
| Channels and typed messages | `MuxChannel` send/receive with cancellation, `ChannelListener` (accept, reject, disposal rejects queued requests), `IMessageSerializer<T>` for raw bytes, UTF-8 and System.Text.Json source-generated `JsonTypeInfo<T>` (AOT-safe) |
| Protocol negotiation (`ProtocolDescriptor`) | Handshake `uint format(1) | uint min | uint max | uint count | string extension* | raw app`. The negotiated version is the highest common version; extensions are the intersection. Remote extensions must be non-empty and strictly sorted (canonical); versions are bounded to uint32. Incompatible or malformed peers are rejected and the listener continues |
| Streams (`MuxStream : Stream`) | Credit-based flow control: handshake `uint format(1) | uint window | raw app`; messages 0 data, 1 credit (uint bytes), 2 end, 3 abort (uint code, string reason). Default window 256 KiB. A peer exceeding its credit aborts the stream. `CompleteWritesAsync` sends end; closing before both directions end aborts (like a TCP reset); a close without end is reported as truncation, never as end of stream; a canceled or partial write aborts rather than truncating silently |
| RPC (`RpcChannel`) | Messages 0 request (uint id, string method, raw), 1 response (uint id, raw), 2 error (uint id, uint code, string), 3 cancel (uint id). Raw and typed calls, application error codes (internal errors hide details), `MethodNotFound`, `InvalidRequest`, `Busy`, bounded in-flight calls (callers wait for a slot) and concurrent handlers, cancellation reaches the handler, closed channels fail pending calls and nothing is replayed. Duplicate in-flight ids and unknown types close the channel. Not wire-compatible with protomux-rpc (not required) |
| Contact-record serving (`IT.Network.ContactRecordExchange`) | Phase 5 deferral: protocol "it.network/contact-record" v1 over RPC, method "get", request is the peer ID text, response is the signed contact record v1; not found is error 256. The client verifies the record (signature, peer binding, expiry) and imports it into the `ContactRecordStore`; forged or other-peer records are reported `Invalid` |
| `SwarmPeer.Session` (API addition, `IT.Network.Swarm`) | The swarm's per-peer stream wrapper is now a `SecureSession` subclass exposed as `SwarmPeer.Session` (`Stream` returns the same object), so swarm peers can be multiplexed without weakening the SecureSession-only constructor; end-of-connection bookkeeping is unchanged |
| Harness | Every admitted swarm peer is multiplexed: a chat channel ("it.network/harness-chat", opened by the initiator) carries messages; "Send random stream (MiB)" sends up to 1 GiB of random data on a new "it.network/harness-transfer" stream and both sides log the byte count and SHA-256 |
| JS oracle | `tests/interop/protomux-3.13.1` (exact pins, `package-lock.json`) and `tests/interop/protomux-oracle.js`: generates the raw fixtures (`tests/IT.Network.Multiplexing.Tests/Fixtures/protomux-3.13.1.json`, hex) and runs a live uint24-framed TCP peer. Node.js is a test oracle only. CI installs it with `npm ci --ignore-scripts` |

### Defaults (approved by the owner 2026-12-15, decision 4)
`MaxFrameBytes` 64 KiB, `MaxChannels` 256, `MaxRemoteChannels` 64, `MaxPendingIncomingChannels` 32, `MaxProtocolNameBytes` 256, `MaxChannelIdBytes` 256, `MaxHandshakeBytes` 16 KiB, `ChannelReceiveBufferBytes` 256 KiB (must be at least `MaxFrameBytes`), `ChannelReceiveBufferMessages` 1024, `MaxQueuedSendFrames` 64, `MaxQueuedControlFrames` 1024, `CloseTimeout` 2 s. Streams: window 256 KiB. RPC: `MaxInFlight` 64, `MaxConcurrentHandlers` 64, `MaxMethodNameBytes` 128, `MaxErrorMessageBytes` 1024.

### Commands and results
| Command / platform | Result |
|---|---|
| `dotnet build IT.Network.slnx -c Release` (win-x64, warnings as errors) | Success, 0 warnings |
| `ITNET_REQUIRE_INTEROP=1 dotnet test --project tests/IT.Network.Multiplexing.Tests -c Release` (win-x64, Node v24.21.0) | **54/54 passed, 0 skipped**; 10 consecutive runs after the final change with 0 failures (earlier: 8 full-suite runs, and `SecureSessionTests` 10 runs, 0 failures). Covers: compact-encoding vectors and strict rejection; fixtures regenerated from the pinned oracle and byte-identical opener/responder frames (including batch decoding); live JS Protomux interop; 100 concurrent channels with per-channel order; simultaneous opens; frame and queue limits; backpressure; cancellation; malformed, oversized and truncated frames; remote channel limit; disposal; 3 MiB streams both ways with flow control; a slow stream reader does not block other channels; abort/end/truncation semantics; credit violations; RPC (typed, errors, busy, cancellation, no replay, violations, in-flight limit); negotiation; channels, streams and RPC over real TLS PQC sessions; contact-record exchange; a session rejected by the dialer ends the responder's multiplexer within 5 s; only `SecureSession` can be multiplexed; a plaintext JS Protomux peer is refused by the secure listener |
| All other test projects, win-x64 (`dotnet test --project tests/<name> -c Release --no-build`) | Cryptography 25 (3 skipped), HyperDHT.Native 16 (14 skipped), HyperDHT 32 (23 skipped), Identity 78, Architecture 4, Discovery 19, NatProbe 30 (2 skipped), Security 40 (7 skipped), Swarm 15, TestHarness 17 (3 skipped): **0 failed**; skips are native/OpenSSL tests by design on this machine |
| WSL Ubuntu linux-x64, `ITNET_REQUIRE_NATIVE=1 ITNET_REQUIRE_INTEROP=1 dotnet test --project tests/IT.HyperDHT.Tests` | **32/32 passed, 0 skipped** (after the `SwarmPeer` change) |
| WSL linux-x64, `ITNET_REQUIRE_INTEROP=1` Multiplexing, Swarm and Architecture tests | 54/54, 15/15, 4/4 passed, 0 skipped |
| WSL linux-x64, `ITNET_REQUIRE_NATIVE=1 dotnet test --project tests/IT.Network.TestHarness.Tests` | **17/17 passed, 3 consecutive runs**. The native swarm test now exchanges chat messages both ways over the multiplexed chat channel and sends a 3 MiB stream whose SHA-256 matches on both sides. The first attempt failed: the harness sender disposed the stream right after ending writes, which aborts by design; the sender now waits for the receiver's end |
| CI run 49440036373 (`b3ab82e`) | Managed jobs failed: `Cancellation_stops_waiting_operations_without_breaking_the_multiplexer` assumed the listener always skips a canceled open, but on CI the request was dequeued before its close arrived. The library behaves as documented (an already-dequeued request becomes a channel the peer closes); the test was fixed in b7a3f55. Native and AOT jobs passed |
| CI run 49442552420 (`b7a3f55`) | **All required jobs passed**: managed ubuntu-24.04 x64/arm64 and windows-2025 (including the Multiplexing step with `ITNET_REQUIRE_INTEROP=1` and the pinned protomux oracle), native linux-x64 and win-x64, NativeAOT linux-x64, linux-arm64, win-x64 and osx-arm64. macos-15 managed (non-blocking) failed in the Phase 5 test `Simultaneous_dials_converge_on_the_same_single_connection`: it asserted while each side still held its own outgoing connection, before the inbound handshake completed and the lower-peer-ID rule replaced one. The test now waits for both sides to hold the same connection (5 local runs, 0 failures); the swarm logic is unchanged |
| CI run 49443532311 (`42dabaf`) | Native win-x64 failed in the harness swarm test: `PeerSwarm.Peers` lists a peer just before the harness's `PeerConnected` handler registers its multiplexer, and the test sent in that window ("The peer is not connected"). `SwarmSession.Peers` now lists only multiplexed peers. WSL linux-x64 `ITNET_REQUIRE_NATIVE=1` harness tests: **17/17, 5 consecutive runs**. All other required jobs passed |
| CI run 49444574594 (`7b54dfb`), all 10 jobs | **Success**, including macos-15 managed and osx-arm64 AOT (non-blocking): managed ubuntu-24.04 x64/arm64, windows-2025 and macos-15 (Multiplexing with the protomux oracle required), native linux-x64 and win-x64 (native, interop, harness), NativeAOT on four RIDs |

### Known limitations (not hidden)
- **Plain channels that are not read are closed (decision 5).** When a plain channel's receive buffer overflows, that channel alone is closed (`ChannelCloseReason.ReceiveBufferOverflow`); messages sent after the overflow are lost, and the application sees `LimitExceeded` after the buffered ones. Streams and RPC are bounded by their own credit and in-flight limits instead. An `RpcChannel` must wrap its channel as soon as it is opened or accepted; until then the channel is plain.
- **Contact-record relay privacy (decision 3).** Peers answer `get` for any record they have cached, so a query reveals whether the answering peer has cached that record.
- A request already dequeued by `AcceptRequestAsync` is the application's responsibility until accepted or rejected; listener disposal rejects only requests still queued.
- If a paired open carries an oversized handshake, it is rejected, but the local outgoing channel stays `Opening` until the peer answers or the open is canceled.
- RPC is not protomux-rpc wire-compatible; Protomux compatibility is claimed for framing, control messages and channel message layout only.
- No delegation exchange or tier-2 rekey (deferred in Phase 4).

### Phase 6 gate assessment
| Gate requirement | Status | Evidence |
|---|---|---|
| Pinned Protomux raw fixture interop | Met | Fixtures from protomux 3.13.1, byte-identical frames both roles, live JS peer (win-x64, linux-x64; CI) |
| Concurrent channels and large streams | Met | 100 concurrent channels; 3 MiB streams both ways; harness 3 MiB transfer over native HyperDHT with PQC |
| Cancellation, malformed frames, bounded queues and backpressure | Met | Multiplexer, stream and RPC tests above |
| Legacy rejection | Met | SecureSession-only constructor (reflection test); plaintext JS Protomux peer refused by the secure listener |

### Owner decisions (2026-12-15)
1. **B. Framing and control layout frozen, plus a session format byte.** Each side of a secure-session multiplexer first sends one byte, `Multiplexer.SessionFormatVersion` = 1, then Protomux 3.13.1 frames (uint24-LE length prefix, open/reject/close). Any other first byte fails the multiplexer with `ProtocolViolation`; a session that ends before it is a clean end. The internal raw constructor used only for the JS Protomux fixture and live tests sends no such byte, so those stay byte-identical to Protomux.
2. **A. Negotiation v1, stream v1 and RPC v1 frozen** as specified in "Work completed".
3. **A. Contact-record serving v1 frozen** ("it.network/contact-record", method "get", not found = 256). Peers serve any record they have cached (relay), with the privacy trade-off listed under Known limitations.
4. **B. Defaults approved with two changes:** `ChannelReceiveBufferBytes` 256 KiB (was 1 MiB) and `MaxRemoteChannels` 64 (was 256). Everything else as proposed.
5. **B. Plain-channel overflow closes only that channel**, and the session keeps flowing (replaces the head-of-line pause). Stream and RPC channels are created in wait mode: their pumps drain the channel eagerly and enforce credit or in-flight bounds, so a briefly full buffer pauses the read loop instead of closing an honest stream (for example, many tiny writes within the window). A pending (not yet accepted) incoming channel that overflows is rejected.
6. **A. `SwarmPeer.Session` approved.** Its documentation now says to use the session directly or a multiplexer over it, never both.

### Implementing the decisions (2026-12-15)
- `Multiplexer`: session format byte (decision 1); `TryEnqueue` and per-channel overflow close (decision 5); `MuxStream` and `RpcChannel` use wait mode; new defaults (decision 4). Docs that called the formats and defaults proposals now call them frozen or approved.
- **Remote-channel limit fix found while applying decision 4.** With `MaxRemoteChannels` at 64, the 100-channel test failed: the peer's opens that answer this side's own opens counted against the limit, and several peer opens over the limit in flight at once were a protocol violation (the peer skips identifiers this side rejected) instead of rejects. Now `MaxRemoteChannels` bounds only peer-initiated opens; answering opens are bounded by `MaxRemoteChannels + MaxChannels`; every open over its limit is rejected. The limit test now also sends three over-limit opens at once and checks each is rejected while both multiplexers stay up.
- New tests: an overflowing plain channel is closed (reader drains 4 buffered messages, then `LimitExceeded`; sender sees `Remote`) while another channel keeps flowing; a stream with 200 one-byte writes over a 4-message channel buffer is not closed; the session format byte is sent first and a peer's byte 1 is accepted; bytes 0 and 2 fail with `ProtocolViolation`. The old backpressure test was replaced.

| Command / platform | Result |
|---|---|
| `dotnet build IT.Network.slnx -c Release` (win-x64) | Success, 0 warnings |
| `ITNET_REQUIRE_INTEROP=1 dotnet test --project tests/IT.Network.Multiplexing.Tests -c Release` (win-x64) | **58/58 passed**, 10 consecutive runs, 0 failures |
| `dotnet test IT.Network.slnx -c Release --no-build` (win-x64) | 334 total, 282 passed, **0 failed**, 52 skipped (native/OpenSSL by design on this machine) |
| WSL linux-x64: HyperDHT (`ITNET_REQUIRE_NATIVE=1`), Multiplexing, Swarm, Architecture (`ITNET_REQUIRE_INTEROP=1`) | 32/32, 58/58, 15/15, 4/4 passed, 0 skipped |
| WSL linux-x64, `ITNET_REQUIRE_NATIVE=1` TestHarness tests | **17/17, 3 consecutive runs** |
| CI run 49656436191 (`f28b076`) | **All 8 required jobs passed**: managed ubuntu-24.04 x64/arm64 and windows-2025 (Multiplexing with the protomux oracle required), native linux-x64 and win-x64 (native, interop, harness), NativeAOT linux-x64, linux-arm64 and win-x64. macos-15 managed and osx-arm64 AOT (non-blocking) were still queued when recorded |

**Gate passed (2026-12-15).** Owner decisions recorded and implemented; required CI green (run 49656436191). Phase 7 does not start without the owner.

### Owner questions (as asked)
1. Freeze the Protomux-compatible framing and control layout as implemented (uint24-LE frames, Protomux 3.13.1 control messages)?
2. Freeze negotiation handshake v1, stream protocol v1 (window, credit, end, abort) and RPC v1 as specified above?
3. Freeze contact-record serving v1 ("it.network/contact-record", method "get", not-found 256)?
4. Approve the proposed defaults listed above?
5. Accept head-of-line backpressure for raw channels (streams use credit), or require per-channel credit for all channels?
6. Approve the `SwarmPeer.Session` (`SecureSession`) public API addition?
---

## Phase 7: Adaptive connectivity

### Owner decisions (2026-12-15)
Questions asked one at a time with options and tradeoffs before any Phase 7 code was written.

1. **Relay implementation: C.** The default is the native hyperdht-cpp blind relay. A .NET relay is the fallback: peers make raw HyperDHT connections to it, it pairs them by token and copies bytes, and the PQC TLS session runs end to end inside, so the relay cannot read payload. **Revised by the owner on 2026-12-15:** the .NET fallback is deferred to the backlog, and the native relay is the only Phase 7 relay.
   - The native `BlindRelayServer` exists but is not wired to a live node and has no C API. That needs a fork patch plus an end-to-end native test before we rely on it (04-networking: verify native relay support first).
   - The .NET pairing format needs an owner freeze before it ships.
2. **Relay admission: A.** Relays are open to any client and protected by limits only:
   - maximum concurrent pairs, in total and per client key;
   - a pairing timeout (15 s, the native default) and an idle timeout;
   - bandwidth caps per pair and per relay;
   - temporary bans.
3. **Volunteer relays: C.** Volunteers announce themselves on a well-known DHT topic. Relaying is off by default and the application must opt in explicitly. Volunteers become publicly discoverable, an abuse and privacy trade-off that must be documented, and their default limits are tight.
4. **Resumption: C.** Resumption uses TLS 1.3 PSK resumption with a fresh hybrid key exchange (`psk_dhe_ke`); PSK-only `psk_ke` is rejected.
   - Tickets are single-use, short-lived, and bound to the authenticated peer ID; expired or replayed tickets are rejected.
   - Trade-off: a resumed connection is authenticated by the earlier hybrid session's secret rather than by fresh ML-DSA signatures. This is to be documented in 03-security.md.
   - **Precondition:** a feasibility spike must show that BouncyCastle supports `psk_dhe_ke` with `SecP384r1MLKEM1024`. If it doesn't, work stops and the owner is asked; no silent substitution.
   - This mechanism also carries the Phase 4 tier-2 rekey carry-forward.
5. **Channel recovery: B.** Every multiplexed channel recovers automatically.
   - Each channel uses sequence numbers and acknowledgements, with a bounded buffer of unacknowledged outbound data, and suppresses duplicates.
   - Streams resume at the acknowledged offset. RPC re-sends only methods registered as idempotent; other in-flight calls fail with an "outcome unknown" error.
   - This changes the frozen Phase 6 channel format, so the session format byte goes from 1 to 2. The new format needs an owner freeze.
6. **Defaults approved:**
   - recovery window: 30 s;
   - unacknowledged buffer: 1 MiB per channel, 8 MiB per session;
   - resumption ticket lifetime: 5 minutes.

**Assumption (not separately asked):** the direct-upgrade policy. While a connection is relayed, holepunching is retried in the background with exponential backoff. On success, the session migrates to the direct path through resumption, and the relay path closes after the migration.

### Implementation order
1. Fork patch: C API to run `BlindRelayServer` on a node, with limits; end-to-end native relay test.
2. IT.HyperDHT bindings: relayed connect, server relay-through, relay node.
3. IT.Network.Relay app (Docker): configuration, health checks, limits.
4. PSK resumption feasibility spike (gate for steps 6–7).
5. .NET fallback relay (deferred by the owner, 2026-12-15) and volunteer relays (done, 7.7).
6. Migration and resumption.
7. Channel recovery (format version 2).
8. Harness: relay selection, direct upgrade, migration events.
9. Tests and CI evidence.

### Increment log

**7.1 Resumption (commit 431c022).** Feasibility spike passed; details and source citations are in docs/evidence/phase7-resumption.md.
- BouncyCastle 2.7.0 has no NewSessionTicket resumption, but supports RFC 8446 external PSKs, and its server only selects them in `psk_dhe_ke` mode.
- Realization of decision 4: the responder issues a random 48-byte PSK (32-byte identity, 5-minute lifetime, single use, bound to peer and context) inside the established session. The initiator presents it as an external PSK with the `SecP384r1MLKEM1024` key share. No key derivation was invented.
- Tests: `dotnet test --project tests\IT.Network.Security.Tests -c Release`. 50 total, 0 failed, 43 passed, 7 skipped (the OpenSSL oracle is not on the Windows PATH). Three consecutive runs gave the same result.
- One test fix while stabilizing: when a `psk_ke`-only offer is refused, the TLS 1.3 client can finish before the server's alert arrives, so the test now asserts that the PSK was not selected rather than requiring a client-side exception.

**7.2 Logical session and channel recovery (IT.Network.Multiplexing).**
- **Realization of decision 5 (needs owner confirmation).** Recovery runs at session level below the unchanged Phase 6 multiplexer, not per channel.
  - `ResumableSession` is an ordered, exactly-once byte stream carried over successive `SecureSession` transports: byte offsets, acknowledgements, retransmission from the peer's received offset, duplicates dropped by offset, and a gap fails the session.
  - Every channel, stream and RPC recovers automatically. Because bytes are delivered exactly once, an in-flight RPC (idempotent or not) completes exactly once when recovery succeeds, and nothing is ever re-issued.
  - If recovery fails, the window expired, or the responder lost the session, the multiplexer fails with `MultiplexerError.TransportLost`. Pending RPCs fail with "the request was not retried" (unknown outcome).
  - The Protomux frame format from Phase 6 is unchanged. The new layer has its own per-transport format byte 2, so a format-1 multiplexer peer is refused.
  - Idempotent-method registration is therefore unnecessary and was not added.
- **Proposed wire format (needs owner freeze).** Per transport:
  - format byte `2`;
  - a hello from each side: `kind(1) | session id(32, random) | received offset (uint64 LE)`, initiator first; kinds are 0 new, 1 resume, 2 accepted, 3 unknown session;
  - then records:
    - data: `1 | offset u64 | length u32 (≤ 64 KiB) | bytes`;
    - ack: `2 | offset u64`;
    - ticket (responder to initiator): `3 | length u16 | ResumptionTicket encoding`;
    - close: `4 | final offset u64`.
- **Approved bounds as implemented:**
  - 30 s recovery window;
  - 8 MiB of unacknowledged bytes per session; writes wait, including while suspended;
  - 1 MiB per channel: the `MuxStream` send window is capped at `MaxUnackedBytesPerChannel` over a resumable session, and message channels remain bounded by the multiplexer send queue inside the session bound;
  - 8 MiB receive buffer: transport reads pause when it is full;
  - 10 s hello timeout; at most 1024 sessions per listener.
- **Security properties:**
  - Only the initiator reconnects, with backoff from 100 ms to 5 s, using the latest ticket once and falling back to a full handshake.
  - The responder issues a new ticket (context = session id) on every transport and revokes older tickets for that session.
  - A replacement transport must authenticate the same peer (`PeerMismatch` otherwise).
  - A resumed transport must carry a ticket issued for that session id.
  - Concurrent replacement transports: the newest wins and older ones are closed.
  - No application bytes are sent before a transport's handshake and hello complete (no zero-RTT data).
- **Tests** (`tests/IT.Network.Multiplexing.Tests/ResumableSessionTests.cs`, all over real TCP loopback with the PQC TLS provider):
  - a 6 MiB stream transfer with two transport kills is byte-exact, and every replacement uses `SecP384r1MLKEM1024` and is PSK-resumed;
  - an in-flight non-idempotent RPC across a transport kill runs exactly once;
  - window expiry gives `TransportLost`, the RPC fails "not retried", the handler ran once, and tickets are revoked;
  - unacked bytes are bounded and writes wait while suspended;
  - duplicates are dropped and a gap fails the session;
  - wrong peer, unknown session and foreign-context ticket are rejected;
  - after a responder restart the session fails fast with `SessionUnknown`;
  - a stale ticket falls back to a full handshake;
  - concurrent migrations combined with a transport kill keep the stream intact;
  - a graceful close ends the stream and revokes tickets.
- **Commands:** `dotnet test --project tests\IT.Network.Multiplexing.Tests -c Release --filter-class *ResumableSessionTests` passed 10/10 in 7 consecutive runs (~20 s each). The full suite with `ITNET_REQUIRE_INTEROP=1` gave 68 total, 0 failed, 0 skipped.
- **One failure fixed:** `Only_secure_sessions_can_be_multiplexed` assumed a single constructor parameter type. It now also allows `ResumableSession` and asserts that it has no public constructors and can only be created over `SecureSession`.
**7.3 Native blind-relay node (fork commit 8abc589, native/patches.md).**
- New C API `hyperdht_relay_*`. A host listens with a normal HyperDHT server and hands each connection to `hyperdht_relay_accept`. The peers' SecretStream runs end to end through the relay, so the relay only forwards UDX packets.
- **Decision 2 limits as implemented:**
  - sessions, total (1024) and per client key (8);
  - pairs, total (512) and per client key (16, pending plus active);
  - pending pairings (1024);
  - pairing timeout 15 s; idle timeout 60 s; bans of 60 s;
  - per-pair and relay-wide rate caps, which default to unlimited and are set by the operator.
- **Confirmed by the owner 2026-12-15 (was an assumption).** Native rate caps are enforced by measurement, not shaping: a peer over a cap is disconnected and banned.
  - A pair that exceeds its sustained rate (with a 4 s burst allowance) is torn down, and the heavier sender's key is banned.
  - While the relay-wide rate over a window of at least 1 s exceeds its cap, new pairs are refused.
  - Shaping would need changes inside libudx. The .NET fallback relay that would have shaped is deferred (owner 2026-12-15).
- **Finding:** when the relay drops a pair, the peers are not notified. libudx relay streams send no destroy packet, so each peer learns of the loss through its own stream timeout (about 18 s on loopback). This matches JS relays. The migration manager's reconnect and recovery layer (7.2) absorbs the delay; faster detection needs a liveness probe and is not assumed.
- **Tests** (`test/test_relay_node.cpp`, loopback testnet):
  - a relayed 256 KiB echo is byte-exact, and the relay path is proven: the client's relay successes = 1, relay `pairs_total` = 1, and `bytes_relayed` >= 2 × payload;
  - a peer destroy is forwarded through the relay;
  - the idle timeout closes the pair, and traffic keeps it alive;
  - the per-pair rate cap closes the pair and bans exactly one key;
  - relay-wide saturation is set and then clears;
  - the per-key session limit refuses the extra connection;
  - options are validated;
  - closing the relay with live sessions is clean.
- **Commands (WSL Ubuntu, GCC 15.2):**
  - `ctest -R RelayNode`: 6/6 passed.
  - `ctest --repeat until-fail:10` over the relay tests: 41/41 passed.
  - ASan/LSan/UBSan Debug build of `test_relay_node` and `test_blind_relay`: clean. The first sanitizer run found a leak, but only in the test (`hyperdht_server_t` handles never freed); fixed.
  - Full `ctest -L unit`: 1186 tests, the same 6 environmental failures, no regressions.
  - `native/verify-linux.sh`: exit 0, 106 exports, native tests 16/16. The ABI probe and `AbiLayoutTests` now cover both relay structs.
  - Bindings regenerated (3 structs, 6 functions), with no other drift.
- **Not verified locally:** the Windows clang-cl build, because Visual Studio is not installed on this machine. CI builds it.

#### 7.4: Managed relay bindings

- **CI for ee297ba (run 49671965440).** The Windows clang-cl build of `ffi_relay.cpp` compiled and linked: 106 `hyperdht_*` exports and no foreign exports. The job then failed because `native/build-windows.ps1` still hard-coded 100 expected exports. The script now counts the `HYPERDHT_API` declarations in `hyperdht.h` (106), so adding a function no longer needs a second edit. Every other job passed (macOS jobs were still queued).
- **`IT.HyperDHT` API:**
  - `HyperDhtNode.StartRelayAsync(keyPair, HyperDhtRelayOptions?, ct)` returns a `HyperDhtRelay`, which provides `PublicKey`, `Completion`, `GetStatisticsAsync` and `DisposeAsync`.
  - `HyperDhtRelayOptions` mirrors the native limits and defaults. Options are validated before any native call.
  - `HyperDhtRelayStatistics` exposes every counter, including `Saturated`.
  - The relay's server firewall calls `hyperdht_relay_check`, so banned or over-limit keys are refused at the handshake. Accepted connections go to `hyperdht_relay_accept`. Refusals are logged at Debug with an 8-hex key prefix only.
  - Shutdown order: disposal closes the relay and its server. On node teardown the relay closes before `hyperdht_destroy`, which owns the server.
  - `HyperDhtConnectOptions.RelayThrough`/`RelayKeepAlive` and `HyperDhtServerOptions.Holepunch`/`RelayThrough`/`RelayKeepAlive` are validated: the key must be 32 bytes and the keep-alive positive. The server keep-alive defaults to the native 5 s.
- **Tests** (`tests/IT.HyperDHT.Tests/RelayTests.cs`, loopback testnet):
  - With holepunching disabled on the server and fast-open and local paths disabled on the client, a 256 KiB transfer through the relay is byte-exact. Client relay successes = 1, relay `PairsTotal` = 1, `ActivePairs` = 1, `BytesRelayed` >= payload, not saturated. Disposal with a live pair completes, and later statistics calls throw `ObjectDisposedException`.
  - The relay completes when its node is disposed.
  - Invalid relay, connect and server options are rejected.
- **Commands:**
  - Windows `dotnet build IT.Network.slnx -c Release`: 0 warnings, 0 errors. The relay tests skip on Windows because no native assets are present locally (expected).
  - WSL `native/verify-linux.sh` with `ITNET_REQUIRE_NATIVE=1`: exit 0, all suites pass, and the 3 relay tests ran and passed. The only skips are the JS-oracle and platform-provider tests, as before.

- **CI for 708dc33 (run 49673181627):** every job passed, including the Windows native job with the export count read from the header, and both macOS jobs.

#### 7.5: Relay service (`apps/IT.Network.Relay`) and container test

- **Service:** a standalone relay node. It joins a private DHT (bootstrap list required) or the public DHT, starts `HyperDhtNode.StartRelayAsync` with every limit configurable by option or `ITNET_RELAY_*` variable, and logs statistics periodically. Every 10 s it rewrites a heartbeat file from the native loop; `--healthcheck` requires it to be no older than 30 s. Shutdown on SIGTERM/SIGINT is clean, and exit codes are 0, 1, 64, 66 and 70. Operator documentation, including what the relay can observe, is in `apps/IT.Network.Relay/README.md`.
- **Relay key storage (confirmed by the owner 2026-12-15):**
  - The relay's HyperDHT seed is stored as an `IT.Identity` `EncryptedKeyFile`: content type `it.network.relay-seed`, Argon2id, AES-256-GCM, mode 0600.
  - The passphrase comes from a file, a Docker secret by default, of 16–1024 bytes; one trailing newline is stripped.
  - `--init-key` creates the file and refuses to overwrite it. A missing or undecryptable key exits 66; a key is never generated silently.
  - Reason: peers name the relay by its public key, so the key must survive restarts. The approved Phase 3 key-file format avoids storing the seed in plaintext.
- **Confirmed by the owner 2026-12-15:** the default relay port is 49738/udp, the bootstrap port plus one.
- **Image (`apps/IT.Network.Relay/Dockerfile`):**
  - the same three stages and digest-pinned base images as the bootstrap image;
  - non-root `app` user, with a `/data` volume owned by it;
  - `HEALTHCHECK --healthcheck`, `STOPSIGNAL SIGTERM`, JSON logs.
- **Fork fix found by the container test (fork commit `5409131`, native/patches.md):**
  - The relay accounted bytes only on its timer tick, so a pair that transferred and closed between ticks lost everything since its last sample. A relayed 256 KiB JS echo was recorded as 11799 bytes.
  - `BlindRelayServer` now reports each link's final byte count when the link leaves its session.
  - Rate-cap enforcement on live pairs was unaffected.
  - Release: `test_blind_relay` 46/46, `test_relay_node` 6/6 and `test_relay_upgrade` 20/20 pass.
  - `test_blind_relay` and `test_relay_node` are clean under ASan/UBSan.
- **Container test (`native/docker-relay-test.sh`, new CI step in the native linux-x64 job):**
  - usage error exits 64, and a missing passphrase exits 66;
  - `--init-key` into a volume prints the public key, and a second run refuses with exit 66;
  - the key file is `600` and owned by uid 1654 (non-root); the image has no compiler and no SDK;
  - the Docker healthcheck reports healthy.
  - Relayed echo: a JS hyperdht 6.37.0 server (firewalled, holepunching disabled, `relayThrough` = the relay) and a JS 6.29.1 client (`relayThrough`, no fast-open or LAN path) exchange a verified 256 KiB echo.
  - The relay heartbeat must show `pairsTotal` >= 1 and `bytesRelayed` >= 2 × 256 KiB. Before the fork fix it showed 11799; after it, 538772. So the payload went through the relay, not a direct path.
  - The key survives a restart, and SIGTERM exits 0 with a shutdown log.
  - One script bug fixed: `docker logs | grep -q` under `pipefail` failed when `grep -q` closed the pipe early (SIGPIPE). Logs are now captured before grepping.
  - `tests/interop/oracle.js` gains `ITNET_ORACLE_RELAY_THROUGH`.
- **Tests (`tests/IT.Network.Relay.Tests`, added to the solution and to `native/verify-linux.sh`):**
  - Settings: defaults, environment overrides, 15 invalid configurations rejected, key commands.
  - Key store: create and reload, refusal to overwrite, mode 0600, wrong passphrase and tampering rejected, short passphrase rejected, newline handling, missing files.
  - In-process service run: relayed peers move a 64 KiB transfer, the heartbeat shows the pair, and a clean stop deletes the heartbeat.
- **Commands:**
  - Windows `dotnet build IT.Network.slnx -c Release`: 0 warnings, 0 errors.
  - Windows relay tests: 25 total, 22 passed, 3 skipped (they need native assets).
  - WSL `native/verify-linux.sh` at fork `5409131`: exit 0, 106 exports, relay app tests 25/25 with none skipped, every other suite passed.
  - WSL `ITNET_DOCKER=docker.exe native/docker-relay-test.sh`: "docker relay test passed", exit 0.

#### 7.6: Adaptive connectivity (`IT.Network.Connectivity`)

- **Path API (fork commit `ce34722`, native/patches.md):** `hyperdht_stream_path` reports a stream as direct, relayed, or relayed and then upgraded to direct in place. It is exposed as `HyperDhtStream.GetPathAsync` and `HyperDhtStreamPath`. This is read-only, with no wire change.
  - Release native tests: `test_blind_relay` 46/46, `test_relay_node` 6/6, `test_relay_upgrade` 20/20 and `test_c_api` 32/32.
  - The managed node and relay tests assert the path.
- **`ResumableSession.MigrateAsync(ResumableReconnect, ct)` (initiator only):**
  - It moves a live session to a transport opened by a delegate, which receives the latest resumption ticket exactly as a recovery would. The move is therefore a fresh resumed hybrid handshake.
  - The old transport keeps carrying data until the new one is authenticated. If the dial fails, the session stays where it was.
- **`AdaptiveConnector`, `AdaptiveConnection` and `AdaptiveListener` (src/IT.Network/Connectivity):**
  - Paths are tried in a fixed order: direct first (15 s), then each configured dedicated relay in order (20 s each). Only transport failures move on to the next path: `HyperDhtException`, `IOException`, or a connect timeout.
  - A handshake or identity failure is never retried over another path. This keeps a path-downgrade attacker from turning a security failure into a fallback.
  - A resumed handshake must still authenticate the expected `PeerId`.
  - While relayed, the connection checks every 5 s whether the transport upgraded itself in place. It also retries direct in the background: the first attempt after 30 s, doubling on each failure up to 15 min.
  - A successful direct dial migrates the session with `MigrateAsync`, so bytes in flight are not lost.
  - The events are `PathChanged` (Recovered, Migrated, TransportUpgraded) and `DirectUpgradeFailed`. Exceptions from handlers are caught and logged.
  - The listener bounds the session count (1024), concurrent handshakes (64) and the accept backlog (64), and owns the ticket store.
- **Confirmed by the owner 2026-12-15 (were assumptions):**
  - The direct-upgrade policy and backoff defaults above: on by default, first attempt after 30 s, doubling to 15 min, path check every 5 s.
  - A recovery from a relayed path tries the same relay first, then the other relays, and direct last. Otherwise a failed direct attempt (15 s) plus a dead relay (20 s) would exceed the 30 s default recovery window. The background upgrade looks for direct afterwards.
  - `RelayIndex` is -1 on a direct path and also when the responder chose the relay itself.
- **Code review (agent) found three issues, all fixed before commit:**
  1. `MigrateAsync(connect)` held the attach gate while dialing (up to 15 s). A relay lost during an upgrade attempt could not recover until the dial ended. The dial now runs outside the gate, which is taken only to attach.
  2. A failed migration dial discarded a ticket it never presented. Unused tickets are now kept, unless a newer one arrived or the session closed. The reconnect loop follows the same rule.
     - The test now checks that the same ticket is used on the next move.
     - A ticket consumed by a failed handshake is not reused; the next move does a full handshake.
  3. The connection loop spun on a 1 ms wait while suspended once the upgrade time had passed. The upgrade deadline now applies only while connected.
- **Bug found by the tests:** the C# expression `relayIndex < 0 ? null : Relays[i]` yields an empty `ReadOnlyMemory<byte>`, not a null `Nullable`. Every direct attempt therefore failed with "relay public key must be 32 bytes". It is fixed with an explicit nullable cast.
- **Tests (`tests/IT.Network.Tests`, new, added to the solution and to `native/verify-linux.sh`):**
  - Native, on a loopback testnet:
    - A direct path is preferred.
    - Relay fallback: the relay records 1 pair and at least 2 × the payload in bytes.
    - A direct upgrade migrates a live 4 MiB transfer byte-exact, with a resumed ML-KEM-1024 hybrid handshake, and the relay's active pairs drop to 0.
    - Failed upgrades back off while the session stays relayed and usable.
    - Losing relay 0 recovers through relay 1 without losing bytes.
    - No available path raises `IOException`, and options are validated.
  - Managed malicious-relay theory: a recording TCP forwarder that flips a bit or replays a record.
    - The recording contains no plaintext marker and no peer ID.
    - Tampering fails the transport.
    - The session recovers byte-exact over an honest path.
  - ResumableSession: the migrate-with-connect test covers ticket retention, failure and success, and the other new test covers rejection for responders and closed sessions.
- **Commands:**
  - Windows `dotnet build IT.Network.slnx -c Release`: 0 warnings, 0 errors.
  - Windows `tests/IT.Network.Multiplexing.Tests`: 70/70 in 3 consecutive runs.
  - Windows `tests/IT.Network.Tests`: 8 total, 2 passed, 6 skipped (native assets are not present locally).
  - WSL `native/verify-linux.sh` with `ITNET_REQUIRE_NATIVE=1` at fork `ce34722`: exit 0, 107 exports, every suite passed. `IT.Network.Tests` passed 8/8 with none skipped.
  - WSL `IT.Network.Tests` alone with `ITNET_REQUIRE_NATIVE=1`: 8/8 in 2 further runs after the fixes, and 5/5 runs before them.
  - Invalid run, recorded for honesty: one batch of 3 runs failed 6 tests in 1–3 ms each. WSL had cleared `/tmp`, so the run used a missing workspace. That batch is not counted; the full verify above regenerated the workspace.
- **CI for 36eca75 (run 49677047599) failed:** `Concurrent_migrations_and_transport_loss_keep_the_stream_intact` failed on ubuntu-24.04 at `Assert.True(client.Recoveries >= 1)`. Every other job passed.
  - Cause: a test race. The 3 MiB transfer can finish before the 50 ms transport kill, and the assertion then runs before the recovery that the kill forces.
  - The test now waits (bounded) for the recovery and the Connected state. The product code is unchanged.
  - Windows `ResumableSessionTests`: 12/12 in 5 consecutive runs.
- **CI for 6b73670 (run 49685223904):** every required job passed: both native jobs, managed ubuntu x64 and arm64 and windows, and the three AOT jobs. The macOS jobs are non-blocking and were still queued when this was recorded.

#### 7.7: Volunteer relays (decision 3)

- **`VolunteerRelay` (src/IT.Network/Connectivity/VolunteerRelay.cs):** starts the native blind relay on the node under a relay key, announces it on `DiscoveryTopics.Public("it.network/volunteer-relay/v1")`, and re-announces every 5 min. If the first announcement fails, the relay is stopped. Disposal withdraws the announcement (best effort, 5 s) and then stops the relay.
  - The topic reuses the frozen v1 public-topic derivation; only the name is new.
  - `DiscoverAsync` looks up the topic, removes duplicates and excluded keys, and shuffles the result with `RandomNumberGenerator.Shuffle`.
- **Connector:** `UseVolunteerRelays` is off by default and `MaxVolunteerRelays` defaults to 3 (valid range 1–16). Volunteers are discovered lazily, only after direct and every dedicated relay have failed. Discovery excludes the dedicated relays, the node's own key, the target and the last volunteer used.
  - A recovery from a volunteer path tries that volunteer first.
  - `PathChanged` and `AdaptiveConnection.RelayKind` report `Dedicated`, `Volunteer` or `None`. `RelayIndex` is -1 for volunteers.
- **Confirmed by the owner 2026-12-15 (were assumptions):**
  - The topic name.
  - The tight default limits: 64 sessions (2 per key), 16 pairs (2 per key), 32 pending pairings, 15 s pairing timeout, 30 s idle timeout, 5 min ban, 1 MiB/s per pair and 4 MiB/s per relay.
  - The ordering: volunteers come after dedicated relays, at most 3, shuffled.
- **Privacy and abuse:** a volunteer's address is public on the DHT and it carries strangers' ciphertext. A client that opts in exposes its address and traffic pattern to unvetted relays. This is documented in the class docs and in `03-security.md`.
- **Test:** `Volunteer_relays_are_used_only_when_opted_in_and_withdraw_on_dispose`:
  - Discovery finds the volunteer, and an exclusion hides it.
  - With the option off the connect fails with `IOException`.
  - With the option on, the path is Relayed with kind Volunteer, index -1 and an MLKEM1024 group. The volunteer records 1 pair and at least 2 × 256 KiB relayed.
  - After disposal, discovery eventually returns nothing.
  - `MaxVolunteerRelays = 17` is rejected.
- **Commands:**
  - WSL `native/verify-linux.sh` with `ITNET_REQUIRE_NATIVE=1`: exit 0, 107 exports, every suite passed, `IT.Network.Tests` 9/9. Then `IT.Network.Tests` alone: 9/9 in 2 further runs.
  - Windows `IT.Network.Tests`: 9 total, 2 passed, 7 skipped (native assets are not present locally).
  - The WSL workspace moved from `/tmp` to `/root/gen`, because WSL clears `/tmp` on restart (see the invalid run in 7.6).
- **Commit:** aa645c4.

#### 7.8: Harness: relay selection, direct upgrade and migration events

- **`ConnectivitySession` (apps/IT.Network.TestHarness), with a new "Adaptive connectivity" section in the main window.** It can:
  - start an adaptive listener, optionally with holepunching off;
  - connect by listen key and expected peer ID through ordered dedicated relay keys, with opt-in volunteers and an optional direct upgrade;
  - run a dedicated relay or volunteer as a relay, show relay statistics, and find volunteers;
  - send UTF-8 messages over the logical session;
  - toggle "Allow LAN/loopback direct", which forces relays on one machine.
- **Logged events:**
  - relay selection with the candidate summary;
  - `PathChanged` (migrated, transport upgraded in place, recovered), with the handshake kind and key-exchange group;
  - `DirectUpgradeFailed`, with the attempt number, error type and next delay;
  - session state changes and recoveries;
  - the library's own connector, relay and volunteer logs.
- **Display:** each connection shows path, relay kind and index, state, recoveries, migrations, upgrade attempts and failures, and the key-exchange group. The responder's path comes from `AdaptiveListener.GetPathAsync`, and "path unavailable" is shown when it cannot be read. Only public keys and peer IDs are displayed.
- **Tests (`tests/IT.Network.TestHarness.Tests/ConnectivitySessionTests.cs`):**
  - Invalid input fails without starting anything.
  - On a three-node loopback network, with node A as the relay and B with holepunching off:
    - the first path is "Relayed via dedicated relay #0";
    - messages flow both ways;
    - the relay records a pair;
    - allowing local direct produces "migrated to path Direct without losing bytes; resumed hybrid handshake, SecP384r1MLKEM1024", after which messages flow both ways on the direct path;
    - the volunteer relay is found by another node;
    - stopping the nodes stops the listener and the relay.
  - The first run failed: the test expected a "full" handshake on migration, but migration is designed to use the ticket (psk_dhe_ke, still a fresh hybrid exchange). The expectation was corrected, and the failure message now includes the logs.
- **Commands:**
  - Windows `dotnet build IT.Network.slnx -c Release`: 0 warnings, 0 errors.
  - WSL `IT.Network.TestHarness.Tests` with `ITNET_REQUIRE_NATIVE=1`: 19/19 in 3 consecutive runs.
  - Windows `IT.Network.TestHarness.Tests`: 19 total, 15 passed, 4 skipped (they need native assets).
- **Commit:** 45e9a79.

#### 7.9: Security documentation

- `docs/03-security.md` gained "Phase 7 implementation notes". The confirmed requirements text is unchanged. The notes cover:
  - The resumption trade-off. A resumed connection is authenticated by the previous session's PSK instead of new ML-DSA-87 signatures, but it still runs a fresh hybrid exchange.
  - Ticket behaviour: tickets are single-use and live 5 min; the store holds at most 10,000 tickets; zero-RTT data is never sent.
  - No downgrade fallback when security checks fail.
  - What relays can observe.
  - Rate caps disconnect a peer rather than shaping its traffic (confirmed by the owner 2026-12-15).
  - Volunteer privacy and abuse.

#### Phase 7 gate assessment (docs/phases/07.md)

| Gate item | Evidence | Result |
|---|---|---|
| Direct and relayed encrypted transfer | `AdaptiveConnectivityTests.Direct_path_is_preferred_and_carries_the_pqc_session`, `Relay_fallback_carries_only_ciphertext_of_the_pqc_session`, volunteer test, harness `RelaySelectionDirectUpgradeAndMigration…` | Passed (WSL native, see 7.6–7.8) |
| Relay cannot read payload | Native blind relay forwards ciphertext of the TLS 1.3 PQC session. `MaliciousRelayTests`: the recording holds no plaintext marker or peer ID, and tampering or replay fails the transport. Relay byte counts are at least 2 × payload. | Passed |
| Fresh hybrid on migration | `Direct_upgrade_migrates_a_live_transfer_byte_exact_with_a_fresh_handshake` (MLKEM1024 group, resumed psk_dhe_ke); `Interrupted_stream_transfer_resumes_byte_exact_over_fresh_resumed_handshakes`; harness migration log | Passed |
| Expired/replayed resumption rejected | `ResumptionTests.Replayed_ticket_is_rejected`, `Ticket_expired_at_the_responder_is_rejected`, `Ticket_expired_at_the_client_is_not_sent`, `Tampered_ticket_key_fails_the_binder_check`, `Ticket_is_rejected_by_another_responder_or_without_a_store`; `ResumableSessionTests.Resumption_is_rejected_for_another_peer_unknown_session_or_foreign_ticket`, `Stale_ticket_falls_back_to_a_full_handshake` | Passed |
| Bounded buffers | `Unacked_bytes_are_bounded_and_writes_wait_while_suspended`, `Store_bounds_outstanding_tickets_and_revokes_by_context`, listener and relay limits (7.5, 7.6) | Passed |
| Duplicate suppression and safe recovery | `Duplicates_are_dropped_and_gaps_fail_the_session`, `Concurrent_migrations_and_transport_loss_keep_the_stream_intact`, `Losing_the_relay_recovers_through_the_next_relay_without_losing_bytes`, `Unknown_session_after_responder_restart_fails_fast_as_transport_lost` | Passed |
| Non-idempotent RPC not blindly replayed | `Rpc_in_flight_during_transport_loss_runs_exactly_once`, `Expired_recovery_window_reports_unknown_outcome_without_replay`, `RpcAndNegotiationTests.A_closed_channel_fails_pending_calls_without_replaying_them` | Passed |

- **Gate passed 2026-12-15.** Every owner decision below is resolved. with the evidence above. CI run 49689262441 for f5e3d88 (it contains aa645c4 and 45e9a79) passed every required job: both native jobs, managed ubuntu x64 and arm64 and windows, and the three AOT jobs. macOS managed passed (non-blocking); macOS AOT was still queued (non-blocking).
- **Owner decisions (all resolved 2026-12-15):**
  1. ~~Freeze ticket format v1~~ **frozen by the owner 2026-12-15**: 85 bytes `version(1)=1 | identity(32) | key(48) | lifetime seconds(uint32 LE)`, TLS 1.3 external PSK in `psk_dhe_ke` only, single use, 5 min default lifetime, no zero-RTT data. Recovery format v2 **frozen by the owner 2026-12-15**: format byte `2`, hello `kind(1) | session id(32) | received offset(uint64 LE)` (0 new, 1 resume, 2 accepted, 3 unknown), records `1 data offset(8)|length(4)|bytes` (at most 64 KiB), `2 ack offset(8)`, `3 ticket length(2)|ticket` (at most 256 bytes, responder to initiator), `4 close final offset(8)`; unknown record types fail the session. Option sizes and timeouts stay local and are not part of the format.
  2. ~~.NET fallback relay~~ **deferred to the backlog by the owner 2026-12-15**. Phase 7 relies on the native blind relay. Build the .NET relay only on a concrete need, for example shaping instead of disconnection or a managed relay implementation. It would still need native HyperDHT for its transport and its own frozen pairing format. No pairing format is defined.
  3. **Confirmed by the owner 2026-12-15:** rate caps disconnect and ban rather than shape; the relay seed is stored as an encrypted key file with a passphrase file; relay port 49738/udp; direct upgrade on by default (30 s doubling to 15 min, 5 s path check); recovery from a relayed path tries the same relay, then the other relays, then volunteers, then direct. PSK provisioning as implemented (responder-issued in-band over the established session, memory only, single use, 5 min, bound to peer and context); the volunteer topic name `it.network/volunteer-relay/v1`, the tight default limits, and the ordering (after dedicated relays, at most 3, shuffled, off by default).
---

## Phase 8: Production readiness (in progress)

Requirements: docs/phases/08.md, docs/06-release.md. Owner-gated items (not decided here): original-code license, package IDs and ownership, publishing credentials and release approval, mobile scope, VC++ runtime packaging.

### 8.1 Native RID matrix (commit 71c5df2; CI run 49725132251, all 16 jobs succeeded)

- Native jobs for win-x64, win-arm64 (windows-11-arm), linux-x64, linux-arm64 (ubuntu-24.04-arm), linux-musl-x64 and linux-musl-arm64 (pinned Alpine SDK container), osx-arm64 (macos-15) and osx-x64 (macos-15-intel). Every RID exports 107 `hyperdht_*` symbols and no `uv_`/`sodium_` symbols.
- Full native suites ran on win-x64, win-arm64, linux-arm64, linux-musl-x64 and linux-musl-arm64: Native 16/16, HyperDHT 35 (8 JS-interop tests skipped on musl, no Node.js there), TestHarness 19/19, Security 30/30, Relay 25/25, IT.Network 9/9, Identity 78/78. Cryptography skipped 3 tests on x64 and 12 on arm64 and macOS (platform PQC provider unavailable on those runners; BouncyCastle path tested); skip reasons not yet reviewed.
- **Failure found in the evidence:** on osx-arm64 and osx-x64 most native tests were skipped, not run (Native 4/16, HyperDHT 9/35, TestHarness 15/19, Security 28/30, Relay 24/25, IT.Network 2/9). Five test helpers still skipped every non-Linux, non-Windows OS before checking `ITNET_REQUIRE_NATIVE`. The guard was removed (NativeTestEnvironment, TestNetwork, RawNodeSessionTests, NatProbe ProbeTests, RelayTests). macOS is **not** claimed verified until a CI run executes these tests.
- **macOS proof after the guard fix:** CI run 49728816029 (0d35dc9). osx-arm64 (macos-15) and osx-x64 (macos-15-intel) native jobs passed with every native suite actually running: Identity 78/78, Native 16/16, HyperDHT 35/35, TestHarness 19/19, NatProbe 30/30, Relay 25/25, IT.Network 9/9 (order and project list from `native/verify-unix.sh`). IT.Cryptography 13 passed, 12 skipped: every skip is a `dotnet-platform` provider case (ML-DSA-87, ML-KEM-1024, X25519), because .NET has no platform implementation of them on macOS; the bundled provider cases ran and passed. Managed macos-15: 320 passed, 75 skipped (native-dependent tests without native assets in that job), 0 failed.
- macOS and win-arm64 stay non-blocking (hosted runner capacity, docs/STATUS.md Phase 1 CI).

### 8.2 Packaging, notices, SBOM and consumer tests (commit f748b4b and follow-up)

- `THIRD-PARTY-NOTICES.md`: hyperdht-cpp (LGPL-3.0, fork ce34722; replace or relink by swapping the shared library, loaded through `NativeLibrary`; static and iOS linking not provided), libudx (Apache-2.0, NOTICE reproduced), libsodium (ISC), libuv (MIT), BIP-39 wordlist (MIT), BouncyCastle and Microsoft.Extensions (MIT), platform runtime requirements (VC++ redistributable open; libstdc++/libgcc_s).
- Every package contains README.md (src/PACKAGE-README.md, marked as a development build with unapproved names and license), THIRD-PARTY-NOTICES.md, XML docs, SourceLink and a snupkg. IT.HyperDHT.Native also contains `licenses/` (LGPL-3.0, GPL-3.0, libudx LICENSE and NOTICE, libsodium, libuv LICENSE and LICENSE-extra) and exactly the RIDs requested with `-p:ItNetPackRids` (others are removed by `ItNetFilterNativePackRids`). No license metadata is set (owner gate).
- `native/pack.sh` packs all ten packages; `native/validate-packages.py` checks layout, readme, notices, licenses, nuspec repository URL and commit, IT.* dependency versions and the exact RID set, and fails on anything missing or extra. `native/sbom.sh` writes a CycloneDX 1.7 SBOM (pinned `cyclonedx` 6.3.2 tool) with the NuGet graph plus the four bundled native components at their submodule commits.
- `tests/consumer` now references `IT.Network` and runs, besides the raw HyperDHT stream, a full-stack adaptive connection with the TLS 1.3 PQC session and a 256 KiB transfer.
- CI (this commit): `native-linux-x64` uploads its assets; new `package` job downloads every native artifact, requires the blocking RIDs (linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, win-x64), packs, validates, writes SHA256SUMS and the SBOM and uploads the feed (`0.0.0-ci.<run>`, never published); new `consumer` matrix restores from that feed on all eight RIDs (Linux in clean pinned SDK containers; Windows and macOS on the host, package layout only, non-blocking for win-arm64 and macOS). The per-job consumer steps were moved into this matrix.

Commands and results (2026-12-15, executed):

| Command | Platform | Result |
|---|---|---|
| `native/pack.sh /root/feed consumertest linux-x64` | WSL Ubuntu | Passed after a fix: the validator first reported missing licenses (NuGet treated an extension-less `PackagePath` as a folder; the license files are now copied to obj with `.txt` names) |
| `native/consumer-test.sh linux-x64` (clean noble SDK container, prebuilt feed) | WSL + Docker Desktop | Passed: raw stream 27 bytes; full stack 262144 bytes over a Direct PQC session (`SecP384r1MLKEM1024`); `dotnet run` and `publish -r linux-x64` |
| `ITNET_CONSUMER_HOST=1 native/consumer-test.sh linux-x64` (host mode used for macOS) | WSL Ubuntu | Passed (same output) |
| `native/sbom.sh <dir> 0.0.0-local` | Windows, Git Bash | Passed: 16 components, IT.* at the package version, native components with licenses |
| `dotnet build IT.Network.slnx -c Release` | win-x64 | 0 warnings, 0 errors |

CI run 49728201181 (f748b4b): **failed** in the linux-x64 binding drift check. `dotnet tool restore` on a cold cache reported that the cyclonedx package did not contain `dotnet-CycloneDX`, listing ClangSharp's command (the same manifest restored correctly in WSL with SDK 10.0.405). Fix: CycloneDX was removed from `dotnet-tools.json`; `native/sbom.sh` installs the pinned 6.3.2 into a private tool path.
CI run 49728816029 (0d35dc9): binding drift passed and all 16 build and test jobs passed (every RID, including both macOS native jobs). The package job then **failed**: `native/pack.sh` passed the RID list as `-p:ItNetPackRids=a;b;...`, and MSBuild splits `-p` values on `;` and `,` (`MSB1006: Property is not valid. Switch: linux-musl-arm64`). Local runs had used one RID. Fixed by separating RIDs with `+` in pack.sh and the `ItNetFilterNativePackRids` target. Local check (Git Bash, Windows): packing 7 RIDs from CI artifacts passes validation (10 packages, exact RID set), a 2-RID subset passes with only those RIDs, and `sbom.sh` produces 16 components. The consumer matrix was skipped in that run and has not executed yet.

CI run 49731365612 (ff5caab): **all 25 jobs succeeded.**
- Package job: feed `0.0.0-ci.84` with all eight RIDs, validation passed, native scan and dependency scan passed, SBOM with 16 components, `SHA256SUMS` includes both scan reports.
- Consumer matrix, first execution, all eight RIDs passed: win-x64, win-arm64, linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, osx-x64 and osx-arm64. Each printed `nativeLoaded=True` and `consumer ok: 262144 bytes over a Direct PQC session (SecP384r1MLKEM1024)`. On Windows and macOS this is a host run (package layout only, the runner already has the toolchain runtimes); Linux runs in clean pinned SDK containers.

### 8.3 Release workflow (implemented; not run, it fails at its gate by design)

- `.github/workflows/release.yml`, manual dispatch only (`channel` development or stable, `version`). Never runs on pull requests or from refs other than main.
- `gate` job fails unless all of these hold:
  - the repository variable `ITNET_RELEASE_APPROVED` is `true` (set by the owner after approving names, ownership, license, credentials and the release);
  - `src/Directory.Build.props` contains package license metadata;
  - the version is SemVer 2.0 and not `0.0.0`;
  - development releases are prereleases.
- `build` calls `ci.yml` as a reusable workflow with the release version. In that mode every RID is required, consumer tests for macOS and win-arm64 block, and the concurrency group is separate from push CI.
- `publish-development` (environment `github-packages`, only `packages: write`) verifies `SHA256SUMS` and pushes to GitHub Packages with `GITHUB_TOKEN` (no symbol packages, which GitHub Packages does not host).
- `publish-stable` (environment `nuget-org`, only `id-token: write`) verifies checksums and pushes packages and symbols to NuGet.org with trusted publishing (`NuGet/login` v1.2.0 pinned by SHA, user from `vars.ITNET_NUGET_USER`). No stored NuGet secret.
- Proposal (owner decision): one version for all ten packages per release. docs/06-release.md asks for semantic versioning per package; independent package versions can follow once the APIs stabilise.
- Owner setup needed before the first release: create environments `github-packages` and `nuget-org` with required reviewers; reserve package IDs and configure the NuGet.org trusted publishing policy (repository InvertedTech/IT.Network, workflow `release.yml`, environment `nuget-org`); choose the license; set `ITNET_RELEASE_APPROVED`.
- `actionlint` 1.7.12 (release binary, checksum verified): no findings for ci.yml and release.yml.

### 8.4 Benchmarks and diagnostics export (implemented; local run and CI smoke recorded)

- `apps/IT.Network.Bench`: headless runner on an isolated loopback network (own bootstrapper, two nodes in one process). Scenarios raw/pqc connect, 64-byte round trip and one-way throughput with receiver acknowledgement; one unmeasured warm-up per transport. Reports nearest-rank distributions, managed allocations per iteration, peak working set, heap, GC counts, session parameters, path and node counters. Markdown to stdout, optional JSON (`--json`, format 1). Exit codes 0/64/70.
- The JSON report is the redacted diagnostics export: no keys, peer IDs, topics, certificates or addresses (`grep -ciE 'peer|publickey|address|<ipv4>:'` on the full report: 0). NatProbe remains the export for real-network NAT diagnostics.
- CI: `native-linux-x64` runs `--quick` after the container tests, appends the Markdown to the job summary and uploads `bench-linux-x64` (JSON). It fails only when a scenario fails; there are no thresholds.
- Local evidence (WSL Ubuntu 26.04.1, x64, 20 logical CPUs, .NET 10.0.16, workstation GC, natives from the local consumer feed built from ce34722; Release; default options; exit 0; elapsed 13.2 s; peak working set 118.8 MiB). Path Direct; PQC session TLS 1.3, TLS_AES_256_GCM_SHA384, SecP384r1MLKEM1024, mldsa87. One machine and run only, not a performance promise:

  | Scenario | Unit | n | p50 | p90 | p99 | mean | alloc/iter |
  |---|---|---|---|---|---|---|---|
  | raw.connect | ms | 20 | 4.38 | 5.68 | 6.59 | 4.60 | 76.3 KiB |
  | raw.round-trip | µs | 500 | 496 | 750 | 1308 | 518 | 4.4 KiB |
  | raw.throughput | MiB/s | 5 | 123 | 131 | 131 | 119 | 32.6 MiB |
  | pqc.connect | ms | 20 | 28.08 | 32.80 | 36.58 | 28.50 | 3.7 MiB |
  | pqc.round-trip | µs | 500 | 701 | 1048 | 1375 | 714 | 21.3 KiB |
  | pqc.throughput | MiB/s | 5 | 16.13 | 16.31 | 16.31 | 16.12 | 141.8 MiB |

- Observation (not a release blocker, no change made): PQC throughput is about 7.6x lower than raw and allocates about 4.4 bytes of managed memory per payload byte, so the BouncyCastle TLS record path is the first optimisation candidate. Any change there needs the Phase 4 security tests to stay green.
- `--connects 0` exits 64 with a usage message (Windows, verified).
- CI smoke: run 49731365612 (ff5caab), `native-linux-x64` (ubuntu-24.04, 4 CPUs) ran `--quick` and uploaded `bench-linux-x64.json` (format 1, session SecP384r1MLKEM1024 / mldsa87, path Direct). Example: raw.connect p50 2.41 ms (n=3). Quick-run numbers are smoke evidence only.
### 8.5 Security regression report and scans (implemented; CI proof recorded)

- Report: `docs/evidence/phase8-security-regression.md`. It maps every requirement in docs/03-security.md (primitives, identity, trust, sessions, resumption, relays, discovery, parsing bounds, native boundary) to named tests and lists the gaps for owner review:
  - no coverage-guided fuzzing;
  - no independent external review;
  - no sanitizer run of the whole native suite in CI;
  - no mobile runtime tests;
  - no Windows CFG or Authenticode signing.
- Dependency scan, Windows, 2026-12-16:
  - `dotnet package list --project IT.Network.slnx --vulnerable --include-transitive`: 29 projects, 0 vulnerable;
  - `--deprecated`: 0;
  - `npm audit` on the 4 test-only oracles: 0.
  - CI package job step "Dependency vulnerability scan" fails on any finding and publishes `dependency-scan.txt`. It was proved to fail on a probe referencing System.Text.Json 8.0.0 (2 high advisories, exit 1).
- Native scan: new `native/scan-native.py`; CI package job step "Native asset hardening scan" publishes `native-scan.txt`. Both reports are listed in `SHA256SUMS`.
  - First run on the CI artifacts of 7 RIDs found that glibc linux-x64 and linux-arm64 `libhyperdht.so` and `libuv.so.1` lacked BIND_NOW (partial RELRO). Exit 1, 4 of 14 files.
  - Fixed in `native/build-linux.sh` (`-Wl,-z,relro,-z,now` for both libraries). The WSL linux-x64 rebuild from a clean clone at ce34722 shows `FLAGS_1 NOW`, passes the scan (0 failures), passes `inspect-linux.sh` (0 uv/sodium exports) and runs `IT.Network.Bench --quick`.
  - CI run 49731365612 (ff5caab): the glibc native jobs (linux-x64, linux-arm64) passed their full native suites with the new flags; the package job's scan reported `16 files scanned, 0 with policy failures` across all eight RIDs, including osx-x64; the dependency scan reported 29 projects, 0 vulnerable packages.
  - musl, Windows and macOS passed unchanged. Windows has no CFG and no Authenticode signature (informational, owner decision on signing).
### 8.6 Documentation

- `README.md` rewritten. It replaces the old implementation-package text, which also had broken quotes. It now covers:
  - what the stack is, with Node.js only as a test oracle;
  - development status and the owner-blocked items;
  - the packages;
  - a quick start shortened from `tests/consumer/Program.cs`;
  - build and test commands, the native verify scripts, the apps and the documentation index;
  - API docs: XML docs and SourceLink in every package, no hosted site yet;
  - license status: an AGPL-3.0 `LICENSE` exists, but the original-code license is not confirmed by the owner;
  - private vulnerability reporting.
- Corrected the key exchange group in both readmes: the Phase 4 owner decision is `SecP384r1MLKEM1024` (ML-KEM-1024 + P-384), not X25519 (`src/PACKAGE-README.md` had said X25519 since 8.2).
- New `docs/platforms.md` lists, per RID:
  - the CI runner and the test level (native suite, clean consumer, AOT smoke);
  - blocking or non-blocking;
  - minimum runtime requirements measured from the CI-built binaries (symbol versions, PE imports, Mach-O `LC_BUILD_VERSION`);
  - the hardening state;
  - unsupported platforms: Android, iOS, Mac Catalyst, 32-bit, browser/WASM, FreeBSD, .NET before 10.
- `src/PACKAGE-README.md` now links the platform matrix instead of STATUS.
- **Finding:** the glibc assets require glibc 2.38, GLIBCXX_3.4.31 and CXXABI_1.3.9, because they are built on ubuntu-24.04. Ubuntu 22.04, Debian 12 and RHEL 9 therefore cannot load them.
  - Documented in the platform matrix.
  - Not changed: lowering the baseline means building in an older container. That is a build-environment change for the owner to decide.
  - osx-arm64 and osx-x64 (run 49731365612 artifact): minimum macOS 13.0.
  - Windows needs the VC++ 2015-2022 runtime (`VCRUNTIME140`, `MSVCP140`, plus `VCRUNTIME140_1` on x64) and the UCRT. Whether to bundle it is still open.
- Not added: a hosted API site (docfx). It is optional and needs an owner decision on hosting.
### 8.7 Owner decisions (blocked; nothing decided by the agent)

The Phase 8 gate cannot pass until the owner answers these. The questions were prepared for the owner on 2026-12-16. Recommendations are proposals, not decisions.

1. **License of the original code: DECIDED 2026-12-17 by the owner: AGPL-3.0-or-later, copyright holder InvertedTech.** Applied:
   - `src/Directory.Build.props` sets `PackageLicenseExpression` `AGPL-3.0-or-later` and `Copyright` `Copyright (c) 2026 InvertedTech`. A target copies `LICENSE` into every package as `LICENSE.txt`, because AGPL-3.0 requires the license text to accompany object code.
   - `native/validate-packages.py` now fails without `LICENSE.txt`, the license expression or the copyright line. The first local pack failed on all ten packages with "missing LICENSE.txt"; NuGet treated the extension-less source as a folder, as in 8.2. After the copy target: `native/pack.sh /tmp/licfeed lictest win-x64` (Git Bash, Windows, win-x64 assets from CI run 49731365612) passed validation for 10 packages, and the nuspec shows `<license type="expression">AGPL-3.0-or-later</license>` and the copyright.
   - `LICENSE` is the GNU AGPL-3.0 text. Compared with https://www.gnu.org/licenses/agpl-3.0.txt, the only difference is the line wrap of two lines in the "How to Apply" appendix.
   - README, package README, `THIRD-PARTY-NOTICES.md` and `docs/platforms.md` updated. The bundled licenses (LGPL-3.0, Apache-2.0, MIT, ISC) permit distribution in an AGPLv3 work.
   - The `release.yml` license check now passes; actionlint 1.7.12 reports no findings.
   - Original discussion: the repository had an AGPL-3.0 `LICENSE` file from the initial commit, never confirmed.
   - Options: MIT; Apache-2.0 (patent grant); LGPL-3.0 (matches hyperdht-cpp); MPL-2.0 (file-level copyleft); AGPL-3.0 (strong network copyleft, which also spreads to linking apps).
   - All options are compatible with shipping hyperdht-cpp (LGPL-3.0) as a replaceable shared library.
   - Proposal: Apache-2.0 for maximum reuse, or LGPL-3.0/MPL-2.0 if changes must flow back.
   - Also needed: the copyright holder name.
   - Unblocks: package license metadata (required by `release.yml`).
2. **Package IDs and ownership: DECIDED 2026-12-17 by the owner (option C).**
   - Package IDs are `InvertedTech.*`; namespaces, assemblies and project names stay `IT.*`.
   - The packages are owned by the NuGet.org organization `InvertedTech`, which the owner created on 2026-12-17. https://www.nuget.org/profiles/InvertedTech returned HTTP 200 with 0 packages; the public page does not show whether the account is an organization, so the owner's statement is recorded.
   - The owner will request the `InvertedTech.` ID prefix reservation (email to account@nuget.org from the organization). The agent cannot send it.
   - Checked on 2026-12-17 through the NuGet.org registration API: all ten `IT.*` and `InvertedTech.*` IDs were unclaimed.
   - Applied:
     - `src/Directory.Build.props` sets `PackageId` `InvertedTech.$(MSBuildProjectName.Substring(3))` for `IT.*` projects, and `Authors` `InvertedTech`.
     - `native/validate-packages.py` checks the file names and nuspec `<id>`, and rejects any dependency on an `IT.*` ID.
     - `native/sbom.sh` names our components by package ID and now merges the duplicates the tool emits (project name plus package ID: 25 components and duplicate dependency entries before, 16 components with no duplicate or dangling refs after).
     - `tests/consumer` references `InvertedTech.Network`, and both `nuget.config` templates map `InvertedTech.*` to the local feed only.
     - The README tables list package ID and namespace, and `release.yml` messages are updated.
   - Evidence (Windows, 2026-12-17):
     - The first pack produced `InvertedTech.IT.*`; the validator rejected it with "missing package" for all ten. Fixed with `Substring(3)`.
     - `native/pack.sh /tmp/idfeed idtest win-x64` (win-x64 assets from CI run 49731365612): validation passed for 10 packages.
     - `native/sbom.sh`: 16 components.
     - `native/consumer-test.ps1 -SourceFeed <feed> -Version 0.0.0-idtest`: exit 0, `consumer ok: 262144 bytes over a Direct PQC session (SecP384r1MLKEM1024)`.
     - `dotnet build IT.Network.slnx -c Release`: 0 warnings, 0 errors.
     - CI run 50149110664 (4a9115a, with the lock files): all jobs succeeded, including the package job (pack, validation, SBOM) and the consumer matrix on `InvertedTech.Network`.
   - Remaining owner actions:
     - give the organization at least two owners;
     - request the prefix reservation: deferred by the owner on 2026-12-17 until packages have been pushed to NuGet.org;
     - ~~configure trusted publishing under the organization (item 3)~~ done 2026-12-17.
3. **Credentials, environments and release approval: PARTLY DONE 2026-12-17 (both channels configured; release approval open).**
   - Done (stable channel, NuGet.org):
     - The owner (nuget.org user `IT.Phillip`) created the trusted publishing policy "Github IT.Network policy". The owner's screenshot shows:
       - Active; package owner `InvertedTech`;
       - scope: push new packages and package versions; glob `InvertedTech.*`;
       - GitHub Actions, repository owner `invertedtech` #75557387, repository `IT.Network` #1493569540, workflow `release.yml`, environment `nuget-org`.
       - Unlist and stage scopes are not granted.
     - The agent checked the IDs through the GitHub API: the repo ID is 1493569540 and the owner org ID is 75557387. Both match.
     - Following the setup steps the owner was carrying out, the agent created the GitHub environment `nuget-org` through the API:
       - required reviewer `phillipfisher` (GitHub user 20077695);
       - deployment branches limited to `main`.
     - The agent set repository variable `ITNET_NUGET_USER=IT.Phillip`.
     - The repo is public, so the policy is temporarily active and becomes permanent after the first successful publish. If `IT.Phillip` leaves the organization, the policy stops working.
   - Open:
     - ~~Development channel~~ DECIDED 2026-12-17 by the owner (option A): previews go to GitHub Packages and stable releases to NuGet.org, as `release.yml` already does. The owner first picked B, then corrected it to A before any change was made. The agent created environment `github-packages` (required reviewer `phillipfisher`, deployment branches `main` only) through the API. Consumers of previews need a GitHub token with `read:packages`; GitHub Packages requires it even for public packages.
     - Additional reviewers.
     - `vars.ITNET_RELEASE_APPROVED=true`: set only when a release is approved; not set.
     - Nothing has been published; the publish path is unexecuted.
4. **Mobile scope: DECIDED 2026-12-17 by the owner (option a).**
   - Android, iOS and Mac Catalyst are out of scope for 1.0.
   - The gate's mobile runtime test item is waived by the owner; AOT is covered by the desktop and server AOT smoke tests on every RID.
   - Revisit after 1.0. iOS would first need a licensing decision on static linking of the LGPL library.
   - Options that were offered:
     - (a) declare Android/iOS out of scope for 1.0, so the gate item becomes not applicable and desktop/server AOT smoke covers AOT;
     - (b) add Android (arm64/x64 `.so`, emulator tests);
     - (c) also add iOS, which needs static linking of an LGPL library. The current notice does not cover that, and it needs legal review.
5. **VC++ runtime on Windows: DECIDED 2026-12-17 by the owner (option a).**
   - The DLLs import `VCRUNTIME140`/`MSVCP140` (and `VCRUNTIME140_1` on x64).
   - The VC++ 2015-2022 Redistributable is a documented prerequisite and is not bundled.
   - Applied:
     - On Windows, a failed load now checks whether the runtime DLLs load. If they don't, the failure reason (`HyperDhtNativeLoadResult.FailureReason`, `HyperDhtNativeUnavailableException`) names the missing DLLs and the architecture's `aka.ms/vs/17/release/vc_redist.<x64|arm64>.exe` link. Both links returned HTTP 200 on 2026-12-17.
     - `docs/platforms.md`, `src/PACKAGE-README.md` and `THIRD-PARTY-NOTICES.md` state the prerequisite.
   - Evidence:
     - new test `NativeLoadSmokeTests.Missing_windows_vc_runtime_is_named_with_the_matching_redistributable` (fake loader, x64 and arm64);
     - `dotnet test --project tests/IT.HyperDHT.Native.Tests -c Release --filter-class *NativeLoadSmokeTests` on win-x64: 2 passed, 1 skipped (no local native asset; CI runs it with `ITNET_REQUIRE_NATIVE=1`);
     - `dotnet build IT.Network.slnx -c Release`: 0 errors.
     - A machine actually lacking the runtime has not been tested.
   - Options that were offered:
     - (a) document the VC++ 2015-2022 redistributable as a prerequisite (current state);
     - (b) bundle the app-local runtime DLLs, which is allowed by Microsoft's redistribution terms but needs a notice;
     - (c) link the CRT statically (`/MT`), which changes the build and needs re-verification.
6. **glibc baseline: DECIDED 2026-12-17 by the owner (option a).** The Linux glibc assets need glibc 2.38 (built on ubuntu-24.04), which excludes Ubuntu 22.04, Debian 12, RHEL 9 and Amazon Linux 2023. The baseline is accepted and documented in `docs/platforms.md`; there is no build change.
   - Options that were offered: (a) accept and document (current state); (b) build in an older pinned container (for example a glibc 2.28 manylinux-style image) to support older distributions, which is a build-environment change.
7. **Versioning: DECIDED 2026-12-17 by the owner (option A).** All ten packages share one SemVer 2.0 version and are released together by `release.yml`. A breaking change in any package bumps the major version of all of them, and the packages depend on each other at that exact version. This is the owner-approved reading of "semantic versioning per package" in docs/06-release.md: each package is semantically versioned, and the versions are kept in lockstep. No code change was needed (`release.yml`, `native/pack.sh` and `validate-packages.py` already enforce a single version). Other options offered: independent per-package versions; managed packages shared with the native package separate.
8. **Assurance before 1.0: DECIDED 2026-12-17 by the owner.**
   - **Required before the first stable (1.0) release**, implemented by the agent (8.8):
     - (1) coverage-guided fuzzing of the parsers that take untrusted input;
     - (2) the native test suite under ASan/UBSan/LSan in CI;
     - (3) Windows Control Flow Guard on the native DLLs.
   - **Not required for 1.0** (they remain documented gaps):
     - (4) Authenticode and NuGet author signing; it needs an owner-provided certificate, and NuGet.org adds its repository signature;
     - (5) an independent external security review.
   - Previews to GitHub Packages are not blocked by these items.

### 8.8 Pre-1.0 assurance: sanitizers, fuzzing and Windows CFG (owner decision 8.7 item 8)

Implemented by the agent on 2026-12-17. CI proof is pending (see the end of this section).

**Sanitizers (`native/sanitize-linux.sh`, CI job `native-sanitizers`).**
- What the script does:
  - Builds the fork and its unit tests in Debug with `-fsanitize=address,undefined -fno-sanitize-recover=all`.
  - Checks that every test binary carries the ASan runtime.
  - Runs `ctest -L unit` with LeakSanitizer enabled; any report fails the test.
- Overrides:
  - `ITNET_HYPERDHT_SRC` selects another checkout of the pinned fork.
  - `ITNET_WORK_DIR` keeps the build.
- First full run (WSL Ubuntu 26.04, GCC 15.2): no ASan or UBSan errors, but **60 of 1180 tests failed on leaks**. The leak triage found three library bugs and a set of test-teardown problems:
  - **Library bug 1 (fork `9b059af`):** `QueryState::q` held its query strongly while the query's callbacks captured the state. `RpcSocket::close` drops in-flight requests without calling back, so a canceled or abandoned query was never freed.
  - **Library bug 2 (fork `9b059af`):** `ConnState::query` in `connect.cpp` had the same cycle.
  - **Library bug 3 (fork `8b1039f`):** the holepunch NAT-sampling wait captured its poll function in itself. An abandoned punch leaked its `PunchState`, pool, `Holepuncher` and sleepers, and the open timers made `uv_loop_close` fail with `EBUSY`. Shown by `ConnectVeto.*` (3 tests) and `ConnectPunchAddresses.PunchingRoundGossipsFullSampledSet`.
  - **Test teardown (fork `9ecd8a2`, tests only):**
    - Loops were closed before the test's `RpcHandlers` (with its unref'd gc timer) was destroyed.
    - The socket-pool test kept its refs.
    - C API tests never closed their servers.
    - The LAN peer in `test_connect_paths` was never closed.
- Fixes and documentation:
  - Each fix is in `native/patches.md`. The submodule is pinned to `8b1039f`, pushed to `InvertedTech/hyperdht-cpp` branch `itnet` (fast-forward from `ce34722`), and `THIRD-PARTY-NOTICES.md` is updated.
  - The C ABI is unchanged.
  - Production `HyperDHT::finish_destroy` already destroyed handlers before draining, so bug 1's teardown pattern affected tests only. Bugs 1 to 3 were real leaks in long-running hosts.
- Failure count across the fixes: 60 → 49 after bugs 1 and 2 → 4 after the test teardown → **0 after bug 3**.
- Final run (WSL, at `8b1039f`):
  - Command: `ctest -L unit -j8 --timeout 600 -E 'UdxCross|NoiseCross.HandshakeWithJS|RpcPing.CrossTestWithJS|HyperDHT.ValidateLocalAddressesFiltersInvalidBinds'`.
  - Result: `100% tests passed, 0 tests failed out of 1180` (2 skipped by the suite: `HyperDHT.LiveConnect` and `RpcBootstrap.PingNode1`).
  - The local exclusions are environmental only: WSL cannot spawn `node` for the 5 JS cross-tests, and WSL owns 10.255.255.254. CI runs the suite with no exclusions and with Node.js.
- Not fixed, recorded:
  - `SocketPool::destroy` deliberately keeps refs that are still held, to avoid a use-after-free from late `inactive()` calls. This is documented in `socket_pool.cpp` and bounded.
  - `hyperdht.h` says the `hyperdht_server_create` handle is "owned by the HyperDHT instance", but only `hyperdht_server_close`/`_close_force` frees it; the header comment needs correcting in the fork.

**Fuzzing.**
- **Native (`native/fuzz-native.sh`, CI job `fuzz-native`):**
  - Runs the fork's own 9 libFuzzer targets: compact encoding, DHT RPC messages, handshake and holepunch messages, Noise payloads and handshakes, blind relay, Protomux and secret stream.
  - Built with clang, ASan and UBSan; seeded by the fork's `gen_seeds`; `-timeout=10 -rss_limit_mb=2048`.
- **Managed (`tests/fuzz/IT.Network.Fuzz` and `tests/fuzz/fuzz-managed.sh`, CI job `fuzz-managed`):**
  - Tooling: SharpFuzz 2.3.0 instruments the IT.* assemblies (and BouncyCastle for the TLS targets), and libFuzzer drives them through libfuzzer-dotnet (MIT, pinned commit `bd39d4e`).
  - Seeds come from the real encoders.
  - The 9 targets:
    - `mux`: a multiplexer with plain, stream and negotiated RPC listeners;
    - `negotiation`;
    - `muxstream-handshake`;
    - `identity`: contact records, delegations and revocations;
    - `peerid`: peer ID text and recovery phrases;
    - `keyfile`: encrypted key files under bounded Argon2 limits;
    - `dht`: peer records and lookup values;
    - `tls-server` and `tls-client`: inbound handshake bytes on each side.
  - What counts as a finding: any exception other than the target's documented rejection type, any hang over 10 s, or a completed TLS handshake.
  - The `run <target> <files>` and `seeds <dir>` modes work without the fuzzer (Windows and Linux).
- **Finding (fixed):** within 128 executions the `mux` target hit `ArgumentOutOfRangeException` in `Multiplexer.RemovePendingLocked`.
  - Cause: `Shutdown` cleared the identifier tables under the lock and closed the channels after releasing it. An application `Reject()`/`Close()` in that window indexed the cleared tables.
  - Fix: `CloseChannel` and `CloseOverflowed` return once the multiplexer is closed; `Shutdown` closes every channel.
  - New test `MultiplexerTests.Rejecting_or_closing_while_the_multiplexer_shuts_down_does_not_throw`: fails without the fix (`ArgumentOutOfRangeException`) and passes with it.
  - The crash input replayed 200 times: 36/200 failures before the fix, 0/200 after.
  - `IT.Network.Multiplexing.Tests`: 71/71 passed.
- **Second finding (fixed), from the first CI run (50182202181, job `fuzz-managed`, target `mux`):** `KeyNotFoundException` in `Multiplexer.AcceptLocked`.
  - Cause: the same pattern as the first finding, in more places. A detach removed the channel from the tables under the lock, but the channel only became `Closed` later, outside the lock (`MarkClosed`). Likewise, `OnOpen` made a paired channel `Open` outside the lock. A concurrent `Accept` or `Close` in that window acted on a stale `Pending`, `Opening` or `Open` state:
    - Accept after the peer closed a pending request: this crash.
    - Close of an opening channel after the peer's reject: it could clear an identifier slot that had already been reused.
    - Close in the window before `MarkOpen`: the channel was then reopened.
  - Fix: every state change now happens under the multiplexer lock, together with the table update, in `CloseChannel`, `CloseOverflowed`, `OnClose`, `OnReject`, `DetachAllLocked`, `OnOpen` and `AcceptLocked`. Task and queue completion stays outside the lock.
  - New test `MultiplexerTests.Accepting_while_the_peer_closes_the_request_does_not_throw`: 2000 opens cancelled immediately against a concurrent accept loop. It fails without the fix (`KeyNotFoundException: 'race##'`) and passed 5 of 5 runs with it.
  - The CI crash input replayed 200 times on Windows: 19/200 failures without the fix, 0/200 with it.
  - `IT.Network.Multiplexing.Tests`: 72/72 passed. Whole solution (Release): 398 tests, 332 passed, 66 skipped (external or live), 0 failed. Build: 0 warnings.
  - Harness bug found on the way: instrumented code must not run before `LibFuzzer.Run`, so the target is resolved on the first input.
- **Runs (WSL, 2026-12-17, 60 s per target, both exit 0, no findings):**
  - Managed (instrumented, after the fix), executions per target: `mux` 62,651; `negotiation` 730,509; `muxstream-handshake` 1,018,898; `identity` 678,518; `peerid` 904,688; `keyfile` 889,102; `dht` 1,076,999; `tls-server` 26,606; `tls-client` 50,847. That is about 5.4M in total.
  - Native at `8b1039f`, executions per target: compact 16.9M; messages 15.0M; handshake_msg 15.3M; holepunch_msg 11.5M; noise_payload 7.0M; blind_relay 21.9M; protomux 2.9M; noise_handshake 1.4M; secret_stream 15.9M. That is about 108M in total.
  - An earlier 30 s native run at `ce34722` was also clean (about 41M executions).
- 60 s per target is a smoke-level budget for CI. Longer campaigns use the same scripts with a larger argument.

**Windows Control Flow Guard.**
- `native/build-windows.ps1` compiles and links hyperdht and libudx with `/guard:cf`, and fails if any compile command lacks it (checked through `compile_commands.json`).
- It also fails if the static `libsodium.lib` has no `.gfids` sections.
- The vcpkg triplets (`x64-windows-itnet`, `arm64-windows-itnet`) build every port with `/guard:cf`.
- `native/scan-native.py` now fails a PE image unless all of these hold:
  - `GUARD_CF` is set;
  - the load configuration has a non-empty CF function table;
  - the load configuration has the CF-instrumented flag.
  
  GuardFlags alone is not accepted, because the MSVC CRT objects carry it even in images not linked with `/guard:cf`.
- There is no local MSVC toolchain, so the Windows build is CI-only.

**Other evidence (Windows, local).**
- `dotnet build IT.Network.slnx -c Release`: 0 warnings, 0 errors (the fuzz project is in the solution).
- `IT.Network.Architecture.Tests`: 4/4 passed.
- With the CI-built win-x64 `hyperdht.dll`/`uv.dll` from run 50184826698 copied into `native/artifacts/win-x64` (ignored by git), and `ITNET_REQUIRE_NATIVE=1 ITNET_REQUIRE_INTEROP=1`, the whole solution (Release) gave 398 tests: 387 passed, 10 skipped, 1 failed.
  - The failure is expected: `AbiLayoutTests` fails when native tests are required and `ITNET_ABI_PROBE_OUTPUT` is not set, and the ABI probe is compiled only in CI.
  - The 10 skips: 7 `OpenSslInteropTests` (no OpenSSL 3.5+ on this machine) and 3 X25519 `dotnet-platform` cases (the platform provider has no X25519 on Windows).
  - Without the native DLLs, the 56 additional native tests skip, which is the 66 skips reported earlier. CI builds the native library and runs every job with these variables set.
- actionlint: no findings.

**CI proof.**
- Run 50182202181 (commit 2999c2d) passed every job except `fuzz-managed`:
  - `native-sanitizers`: the fork unit suite under ASan, LSan and UBSan on ubuntu-24.04, with no exclusions and with Node.js.
  - `fuzz-native`: 9 targets × 60 s, no crashes.
  - Both Windows native jobs, built with `/guard:cf`.
  - The package job's `native-scan.txt`: `16 files scanned, 0 with policy failures`. Control Flow Guard reported ok for `hyperdht.dll` (win-x64 1015 and win-arm64 1012 CF function table entries) and `uv.dll` (359 entries each).
  - All managed, native and AOT jobs.
- `fuzz-managed` failed on the second finding above; it is fixed.
- **Run 50184826698 (commit a2e4f4b): all 28 jobs passed**, including `native-sanitizers`, `fuzz-native`, `fuzz-managed` (9 targets × 60 s each, no findings), both Windows `/guard:cf` builds, the package scan and all 8 consumer tests. 8.8 is CI-proven.

### Remaining Phase 8 work
- `vars.ITNET_RELEASE_APPROVED` (owner), then run `release.yml` for a development release and record the evidence. No release has been run.
