using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native.Tests;

// Raw-ABI lifecycle evidence (no managed wrappers): create a DHT on a caller-owned libuv loop with no bootstrap,
// then follow the documented teardown: destroy, drain with uv_run, hyperdht_free, uv_loop_close. Uses the generated
// LibUvNative bindings, which resolve to the single libuv shipped beside libhyperdht.
public sealed unsafe class NativeLifecycleSmokeTests
{
    private static int s_closeCallbacks;

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnClosed(void* userdata) => Interlocked.Increment(ref s_closeCallbacks);

    [Fact]
    public void Create_destroy_drain_free_cycle_closes_cleanly_on_caller_owned_loop()
    {
        NativeTestEnvironment.RequireNativeOrSkip();

        var loop = (uv_loop_s*)NativeMemory.AllocZeroed(LibUvNative.uv_loop_size());
        try
        {
            Assert.Equal(0, LibUvNative.uv_loop_init(loop));

            hyperdht_opts_t opts;
            HyperDhtNative.hyperdht_opts_default(&opts);
            opts.use_public_bootstrap = 0;

            var dht = HyperDhtNative.hyperdht_create(loop, &opts);
            Assert.True(dht != null, "hyperdht_create returned null.");

            var before = Volatile.Read(ref s_closeCallbacks);
            HyperDhtNative.hyperdht_destroy(dht, &OnClosed, null);
            Assert.Equal(0, LibUvNative.uv_run(loop, uv_run_mode.UV_RUN_DEFAULT));
            Assert.Equal(before + 1, Volatile.Read(ref s_closeCallbacks));
            Assert.NotEqual(0, HyperDhtNative.hyperdht_is_destroyed(dht));

            HyperDhtNative.hyperdht_free(dht);
            Assert.Equal(0, LibUvNative.uv_loop_close(loop));
        }
        finally
        {
            NativeMemory.Free(loop);
        }
    }

    [Fact]
    public void Shipped_libuv_is_the_pinned_version()
    {
        NativeTestEnvironment.RequireNativeOrSkip();

        var version = LibUvNative.uv_version();
        Assert.Equal(1u, version >> 16);
        Assert.Equal(51u, (version >> 8) & 0xFF);
    }
}
