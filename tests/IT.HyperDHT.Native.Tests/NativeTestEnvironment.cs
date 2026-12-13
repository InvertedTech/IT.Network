namespace IT.HyperDHT.Native.Tests;

internal static class NativeTestEnvironment
{
    /// <summary>Upper bound for any single native wait so a teardown bug fails the test instead of hanging CI.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <summary>Skips unless the native assets load; with <c>ITNET_REQUIRE_NATIVE=1</c> a missing asset fails instead.</summary>
    public static void RequireNativeOrSkip()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
        {
            Assert.Skip("Native tests cover Linux and Windows only; no other OS is claimed.");
        }

        var load = HyperDhtNativeLibrary.TryLoad();
        if (!load.IsLoaded && !string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_NATIVE"), "1", StringComparison.Ordinal))
        {
            Assert.Skip($"Native asset unavailable for {load.RuntimeIdentifier}: {load.FailureReason}");
        }

        HyperDhtNativeLibrary.EnsureLoaded();
    }
}
