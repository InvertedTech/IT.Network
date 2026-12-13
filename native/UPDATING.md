# Updating the native pin

The pin moves only through a reviewed commit that changes the submodule pointer. Follow these steps:

1. In `native/hyperdht-cpp`, fetch upstream (`https://github.com/jjacke13/hyperdht-cpp`) and review
   every upstream commit since the current base:
   - license changes;
   - new network endpoints and fallbacks (search for hardcoded addresses and port 49737);
   - C ABI changes in `include/hyperdht/hyperdht.h`;
   - submodule (libudx, libuv, libsodium) bumps.
2. Rebase `itnet` onto the new upstream commit, reapply every row in [`patches.md`](patches.md), and
   push `itnet` to InvertedTech/hyperdht-cpp. Never force-push over a commit that a released
   IT.Network version pins. Use a new branch name instead.
3. Run the upstream unit suite (`-DHYPERDHT_BUILD_TESTS=ON`, `ctest -L unit`) on the old and new
   commits. Explain every difference in failures.
4. Bump the submodule in this repository:
   - Run `native/generate-bindings.sh`. If `hyperdht.h` changed, update the expected export count
     in `native/build-windows.ps1`.
   - Update the ABI probe and `AbiLayoutTests` for any changed structures.
5. Run `native/verify-linux.sh`, the network isolation test, and CI (all native jobs). Record
   commands, results and decisions in `docs/STATUS.md`. Update `patches.md` with the new base and
   fork commits.
