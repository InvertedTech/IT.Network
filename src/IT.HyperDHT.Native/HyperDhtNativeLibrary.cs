using System.Runtime.InteropServices;

namespace IT.HyperDHT.Native;

/// <summary>
/// Locates and loads the hyperdht-cpp native library shipped with this package.
/// </summary>
/// <remarks>
/// P/Invoke bindings are generated from the pinned upstream C header and are not present until the
/// Phase 1 license/fork gate is approved (see docs/STATUS.md). This type only reports whether the
/// native asset can be loaded; it never simulates a successful load.
/// </remarks>
public static class HyperDhtNativeLibrary
{
    /// <summary>The platform-neutral native library name (<c>hyperdht.dll</c>, <c>libhyperdht.so</c>, <c>libhyperdht.dylib</c>).</summary>
    public const string LibraryName = "hyperdht";

    private static readonly Lazy<HyperDhtNativeLoadResult> s_loadResult = new(LoadCore, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// Attempts to load the native library once per process and returns the cached outcome.
    /// </summary>
    public static HyperDhtNativeLoadResult TryLoad() => s_loadResult.Value;

    /// <summary>
    /// Loads the native library or throws <see cref="HyperDhtNativeUnavailableException"/> describing why it is unavailable.
    /// </summary>
    /// <exception cref="HyperDhtNativeUnavailableException">The native library could not be loaded.</exception>
    public static void EnsureLoaded()
    {
        var result = TryLoad();
        if (!result.IsLoaded)
        {
            throw new HyperDhtNativeUnavailableException(result.FailureReason ?? "The hyperdht native library could not be loaded.");
        }
    }

    private static HyperDhtNativeLoadResult LoadCore()
    {
        var runtimeIdentifier = RuntimeInformation.RuntimeIdentifier;
        try
        {
            // The handle is intentionally never freed: native code may hold callbacks into this process for its lifetime.
            if (NativeLibrary.TryLoad(LibraryName, typeof(HyperDhtNativeLibrary).Assembly, DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories, out _))
            {
                return new HyperDhtNativeLoadResult(true, runtimeIdentifier, null);
            }

            return new HyperDhtNativeLoadResult(
                false,
                runtimeIdentifier,
                $"Native library '{LibraryName}' was not found for runtime '{runtimeIdentifier}'. Native assets are not yet built or packaged (Phase 1 upstream license/fork gate pending).");
        }
        catch (BadImageFormatException ex)
        {
            return new HyperDhtNativeLoadResult(false, runtimeIdentifier, $"Native library '{LibraryName}' is not valid for runtime '{runtimeIdentifier}': {ex.Message}");
        }
    }
}

/// <summary>Outcome of attempting to load the hyperdht native library.</summary>
/// <param name="IsLoaded"><see langword="true"/> when the native library was loaded.</param>
/// <param name="RuntimeIdentifier">The runtime identifier of the current process.</param>
/// <param name="FailureReason">A diagnostic description when loading failed; otherwise <see langword="null"/>.</param>
public sealed record HyperDhtNativeLoadResult(bool IsLoaded, string RuntimeIdentifier, string? FailureReason);

/// <summary>Thrown when the hyperdht native library is required but cannot be loaded.</summary>
public sealed class HyperDhtNativeUnavailableException : Exception
{
    /// <summary>Initializes a new instance with no message.</summary>
    public HyperDhtNativeUnavailableException()
    {
    }

    /// <summary>Initializes a new instance with the specified message.</summary>
    /// <param name="message">The diagnostic message.</param>
    public HyperDhtNativeUnavailableException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance with the specified message and inner exception.</summary>
    /// <param name="message">The diagnostic message.</param>
    /// <param name="innerException">The underlying exception.</param>
    public HyperDhtNativeUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
