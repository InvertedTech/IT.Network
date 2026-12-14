# Fork patches

The submodule tracks branch `itnet` of
[InvertedTech/hyperdht-cpp](https://github.com/InvertedTech/hyperdht-cpp). It is based on upstream
[jjacke13/hyperdht-cpp](https://github.com/jjacke13/hyperdht-cpp) commit `d228d08`. The library stays
LGPL-3.0, and the fork's source is public at the pinned commit. Every change relative to upstream is
listed here.

| Fork commit | Change | Why |
|---|---|---|
| `8cbe01d` | Queries started on an empty routing table (`dht_ops.cpp` `add_default_bootstrap`) and sparse-table NAT sampling (`holepunch.cpp` `discover_pool_addresses`) fall back only to the instance's configured bootstrap list (`RpcSocket::set_bootstrap_nodes`, set from `DhtOptions::bootstrap`). Previously both used the three hardcoded public nodes regardless of configuration. | Network isolation (docs/02-transport.md, docs/03-security.md). A private or local network must never send to the public DHT. This matches JS dht-rpc, which seeds queries only from `bootstrap`, and JS NAT sampling, which only uses routing-table nodes. |
| `8cbe01d` | New C API `hyperdht_create_bootstrapper(loop, host, port, opts)` wrapping `HyperDHT::bootstrapper`. | Private networks need their own bootstrap nodes (docs/phases/02.md, Docker bootstrap service). Upstream exposes the bootstrapper only in C++. |
| `12b3ccf` | Tests only. Cancel tests (`CAPI.QueryCancel*`, `CAPI.QueryDoubleCancelIsNoop`, `CAPI.QueryFreeDetachesCallbackOnLateDone`, `CFindPeerTarget.BadInputsAndCancellation`) now use a silent loopback seed (`test/silent_seed.hpp`). `DhtOps.FindPeerRandomKey` now opts in to public bootstrap explicitly. | These tests depended on the removed public fallback to keep a query in flight, which meant "unit" tests sent traffic to the public DHT. |
| `4a13254` | `Server::listen` fires `listening` from a new one-shot `Announcer::on_first_update` hook, after the first announce cycle (walk and commits) has settled, instead of synchronously inside `listen()`. `Announcer::start` arms its timers before the first update so a synchronous hook may close the server. Test: `CAPI.ServerListeningWaitsForFirstAnnounceCycle`. | JS parity: `server.listen` awaits `announcer.start()` before emitting `listening`. Without it, a client that looked the server up right after `listening` got "peer not found" (observed in the local testnet isolation probe). The `hyperdht.h` doc already promised this behaviour. |
| `1fb13d1` | `holepunch::local_addresses(port, bind_host)`: a socket bound to `127.0.0.1` advertises only `127.0.0.1`. DHT bind, `local_addresses_now` and the connect LAN shortcut pass the socket's bind host. Test: `HyperDHT.LoopbackBindAdvertisesOnlyLoopback`. | JS parity (`holepuncher.js` `localAddresses`). Before the fix, a loopback-only testnet advertised the machine's interface addresses, and holepunch probes went to them. |
| `47e6ee9` | New C API `hyperdht_stream_destroy(stream)` wrapping `SecretStreamDuplex::destroy`. `on_close` fires exactly once, possibly synchronously, and the handle is freed. Test: `CAPI.StreamDestroyAbortsBothSides`. | JS parity (`stream.destroy()`). `hyperdht_stream_close` is a graceful end that waits for the peer, so a host could not deterministically abort a stream to an unresponsive peer (needed for managed `Dispose` and cancellation). |
| `8c96802` | `HyperDHT::bootstrapper(loop, port, host, opts, bind_host = {})`: a non-empty IPv4 `bind_host` is bound in place of the advertised `host`, which still determines the node id. `hyperdht_create_bootstrapper` uses a non-empty `opts->host` as `bind_host`. The default is unchanged and so is the C ABI. Tests: `CAPI.BootstrapperBindsSeparateAddress`, extended `HyperDHT.BootstrapperRejectsInvalidInputs`. | JS parity (dht-rpc `bootstrapper` binds `opts.host`, default 0.0.0.0, and uses `host` only for the id). Without it, a bootstrap node behind 1:1 NAT (cloud VM, published container port) cannot bind its advertised public address. |
| `6a13dee` | `Holepuncher::destroy()` moves its callbacks into locals and clears the members before the locals die; `PunchState` derives from `enable_shared_from_this` and `complete()` pins itself. Test: `Holepuncher.DestroyReleasingLastOwnerReferenceIsSafe`. | Memory-safety fix. Clearing `on_reset_` in place could drop the last `shared_ptr<PunchState>`, which ran `~Holepuncher` and destroyed the same closure again (double free). Found in real-NAT testing: same-NAT `--no-local` connects crashed the client (Windows 0xC0000374, glibc "double free or corruption"); gdb showed the abort in `Holepuncher::destroy()` from a punch timer. Submitted upstream as jjacke13/hyperdht-cpp#5 (issue #4); drop on merge. |

## Verification (2026-12-13, WSL Ubuntu, GCC 15.2, pinned libuv 1.51.0)

- Upstream unit suite (`ctest -L unit`), 1175 tests:
  - Unpatched `d228d08`: 6 failures.
  - `itnet`: the same 6 failures and no new ones.
  - The 6 failures are environmental:
    - 5 JS cross-tests cannot spawn `node` in that environment.
    - `HyperDHT.ValidateLocalAddressesFiltersInvalidBinds` fails because WSL owns 10.255.255.254.
- Before the test commit, the patch caused exactly the 5 listed cancel/live tests to fail.
- `DhtOps.FindPeerRandomKey` passes against the live public network with the explicit opt-in.
- `native/verify-linux.sh`: 99 `hyperdht_*` exports, 0 `uv_*`/`sodium_*`; managed native tests 16/16.
- At `1fb13d1`: 1177 tests, the same 6 environmental failures; both new tests pass.
- `native/isolation-test.sh` (strace of every UDP send):
  - Patched: 0 non-loopback destinations in all scenarios. The testnet echo succeeds.
  - Unpatched `d228d08` (negative control): 656 non-loopback destinations (no-seed) and 672 (silent-seed).
- At `47e6ee9`: 1178 tests, the same 6 environmental failures; `CAPI.StreamDestroyAbortsBothSides` passes. `native/verify-linux.sh`: 100 `hyperdht_*` exports.
- At `8c96802`: 1179 tests, the same 6 environmental failures; `CAPI.BootstrapperBindsSeparateAddress` and the extended `HyperDHT.BootstrapperRejectsInvalidInputs` pass. Bindings unchanged (100 functions, no drift).
- At `6a13dee`: 1180 tests, the same 6 environmental failures. Without the source change, the new `Holepuncher.DestroyReleasingLastOwnerReferenceIsSafe` aborts with `free(): double free detected in tcache 2`; with the change it passes. Re-tested on the real network: the previously crashing same-NAT WSL to Windows connect now returns a clean `holepunch failed` (native -5) error with exit code 2.
