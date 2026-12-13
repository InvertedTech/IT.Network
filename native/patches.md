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
