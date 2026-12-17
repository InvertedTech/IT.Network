using System.Runtime.InteropServices;

namespace IT.HyperDHT.Native.Tests;

public sealed class NativeLoadSmokeTests
{
    // Set ITNET_REQUIRE_NATIVE=1 on runs that claim native support for the current RID so a missing asset fails instead of skipping.
    private static bool NativeRequired =>
        string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_NATIVE"), "1", StringComparison.Ordinal);

    [Fact]
    public void Native_library_loads_for_current_runtime()
    {
        var result = HyperDhtNativeLibrary.TryLoad();

        if (!result.IsLoaded && !NativeRequired)
        {
            Assert.Skip($"Native asset unavailable for {result.RuntimeIdentifier}: {result.FailureReason}");
        }

        Assert.True(result.IsLoaded, result.FailureReason);
        Assert.Null(result.FailureReason);
    }

    [Fact]
    public void EnsureLoaded_reports_failure_instead_of_simulating_success()
    {
        var result = HyperDhtNativeLibrary.TryLoad();
        if (result.IsLoaded)
        {
            HyperDhtNativeLibrary.EnsureLoaded();
            return;
        }

        var ex = Assert.Throws<HyperDhtNativeUnavailableException>(HyperDhtNativeLibrary.EnsureLoaded);
        Assert.Equal(result.FailureReason, ex.Message);
        Assert.Contains(result.RuntimeIdentifier, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_windows_vc_runtime_is_named_with_the_matching_redistributable()
    {
        var hint = HyperDhtNativeLibrary.MissingVcRuntimeHint(Architecture.X64, name => name != "vcruntime140_1.dll");
        Assert.Contains("vcruntime140_1.dll could not be loaded", hint, StringComparison.Ordinal);
        Assert.Contains("vc_redist.x64.exe", hint, StringComparison.Ordinal);

        var arm = HyperDhtNativeLibrary.MissingVcRuntimeHint(Architecture.Arm64, name => name == "vcruntime140_1.dll");
        Assert.Contains("vcruntime140.dll, msvcp140.dll could not be loaded", arm, StringComparison.Ordinal);
        Assert.Contains("vc_redist.arm64.exe", arm, StringComparison.Ordinal);

        Assert.Empty(HyperDhtNativeLibrary.MissingVcRuntimeHint(Architecture.X64, _ => true));
    }
}