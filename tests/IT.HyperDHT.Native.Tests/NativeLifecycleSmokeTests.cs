using System.Runtime.InteropServices;
using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native.Tests;

// Minimal lifecycle evidence: create a DHT on a caller-owned libuv loop with no bootstrap, destroy it, and
// confirm the close callback fires and the loop closes cleanly. Uses the single shipped libuv copy.
public sealed unsafe class NativeLifecycleSmokeTests
{
    private const string LibUv = "uv";
    private static int s_closeCallbacks;

    // Bind "uv" to the exact libuv file shipped next to libhyperdht so the test uses the same single copy.
    static NativeLifecycleSmokeTests() =>
        NativeLibrary.SetDllImportResolver(typeof(NativeLifecycleSmokeTests).Assembly, static (name, assembly, path) =>
        {
            if (name != LibUv)
            {
                return IntPtr.Zero;
            }

            var file = OperatingSystem.IsWindows() ? "uv.dll" : "libuv.so.1";
            return NativeLibrary.Load(Path.Combine(AppContext.BaseDirectory, file));
        });

    [DllImport(LibUv, CallingConvention = CallingConvention.Cdecl)]
    private static extern nuint uv_loop_size();

    [DllImport(LibUv, CallingConvention = CallingConvention.Cdecl)]
    private static extern int uv_loop_init(void* loop);

    [DllImport(LibUv, CallingConvention = CallingConvention.Cdecl)]
    private static extern int uv_run(void* loop, int mode);

    [DllImport(LibUv, CallingConvention = CallingConvention.Cdecl)]
    private static extern int uv_loop_close(void* loop);

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    private static void OnClosed(void* userdata) => Interlocked.Increment(ref s_closeCallbacks);

    [Fact]
    public void Create_destroy_cycle_closes_cleanly_on_caller_owned_loop()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
        {
            Assert.Skip("Lifecycle smoke test covers Linux and Windows only; no other OS is claimed.");
        }

        var load = HyperDhtNativeLibrary.TryLoad();
        if (!load.IsLoaded && !string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_NATIVE"), "1", StringComparison.Ordinal))
        {
            Assert.Skip($"Native asset unavailable for {load.RuntimeIdentifier}: {load.FailureReason}");
        }

        HyperDhtNativeLibrary.EnsureLoaded();

        var loop = NativeMemory.AllocZeroed(uv_loop_size());
        try
        {
            Assert.Equal(0, uv_loop_init(loop));

            hyperdht_opts_t opts;
            HyperDhtNative.hyperdht_opts_default(&opts);
            opts.use_public_bootstrap = 0;

            var dht = HyperDhtNative.hyperdht_create((uv_loop_s*)loop, &opts);
            Assert.True(dht != null, "hyperdht_create returned null.");

            var before = Volatile.Read(ref s_closeCallbacks);
            HyperDhtNative.hyperdht_destroy(dht, &OnClosed, null);
            Assert.Equal(0, uv_run(loop, 0));

            Assert.Equal(before + 1, Volatile.Read(ref s_closeCallbacks));
            Assert.Equal(0, uv_loop_close(loop));
        }
        finally
        {
            NativeMemory.Free(loop);
        }
    }
}
