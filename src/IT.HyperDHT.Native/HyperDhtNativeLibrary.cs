using System.Runtime.InteropServices;

namespace IT.HyperDHT.Native;

/// <summary>
/// Locates and loads the hyperdht-cpp native library shipped with this package.
/// </summary>
/// <remarks>
/// libhyperdht requires the single shared libuv shipped beside it (<c>uv.dll</c>, <c>libuv.so.1</c>), so both are
/// loaded and P/Invokes of <c>"uv"</c> resolve to that copy. This type only reports whether the native assets
/// can be loaded; it never simulates a successful load.
/// </remarks>
public static class HyperDhtNativeLibrary
{
    /// <summary>The platform-neutral native library name (<c>hyperdht.dll</c>, <c>libhyperdht.so</c>, <c>libhyperdht.dylib</c>).</summary>
    public const string LibraryName = "hyperdht";

    /// <summary>The P/Invoke name of the shared libuv shipped beside libhyperdht.</summary>
    public const string LibUvName = "uv";

    private static readonly Lazy<HyperDhtNativeLoadResult> s_loadResult = new(LoadCore, LazyThreadSafetyMode.ExecutionAndPublication);

    static HyperDhtNativeLibrary() =>
        NativeLibrary.SetDllImportResolver(typeof(HyperDhtNativeLibrary).Assembly, ResolveLibrary);

    private static string LibUvFileName =>
        OperatingSystem.IsWindows() ? "uv.dll" : OperatingSystem.IsMacOS() ? "libuv.1.dylib" : "libuv.so.1";

    // The versioned libuv file name differs from the P/Invoke name on Unix, so map it explicitly; default probing
    // (application directory, then NATIVE_DLL_SEARCH_DIRECTORIES from deps.json) still applies.
    private static IntPtr ResolveLibrary(string libraryName, System.Reflection.Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName == LibUvName && NativeLibrary.TryLoad(LibUvFileName, assembly, searchPath, out var handle))
        {
            return handle;
        }

        return IntPtr.Zero;
    }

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
            var assembly = typeof(HyperDhtNativeLibrary).Assembly;
            const DllImportSearchPath searchPath = DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories;
            if (!NativeLibrary.TryLoad(LibUvFileName, assembly, searchPath, out _))
            {
                return new HyperDhtNativeLoadResult(
                    false,
                    runtimeIdentifier,
                    $"Native library '{LibUvFileName}' was not found for runtime '{runtimeIdentifier}'. Supported runtimes are win-x64, win-arm64, linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, osx-x64 and osx-arm64; a package contains only the runtimes its build verified (native/README.md).{WindowsRuntimeHint()}");
            }

            if (NativeLibrary.TryLoad(LibraryName, assembly, searchPath, out _))
            {
                return new HyperDhtNativeLoadResult(true, runtimeIdentifier, null);
            }

            return new HyperDhtNativeLoadResult(
                false,
                runtimeIdentifier,
                $"Native library '{LibraryName}' was not found for runtime '{runtimeIdentifier}'. Supported runtimes are win-x64, win-arm64, linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, osx-x64 and osx-arm64; a package contains only the runtimes its build verified (native/README.md).{WindowsRuntimeHint()}");
        }
        catch (BadImageFormatException ex)
        {
            return new HyperDhtNativeLoadResult(false, runtimeIdentifier, $"Native library '{LibraryName}' is not valid for runtime '{runtimeIdentifier}': {ex.Message}");
        }
    }

    // Windows reports a missing dependency of a DLL as the DLL itself not loading, so name the VC++ runtime
    // prerequisite (owner decision, docs/platforms.md) when it is the cause.
    private static string WindowsRuntimeHint()
    {
        if (!OperatingSystem.IsWindows())
        {
            return string.Empty;
        }

        return MissingVcRuntimeHint(RuntimeInformation.ProcessArchitecture, static name =>
        {
            if (!NativeLibrary.TryLoad(name, out var handle))
            {
                return false;
            }

            NativeLibrary.Free(handle);
            return true;
        });
    }

    internal static string MissingVcRuntimeHint(Architecture architecture, Func<string, bool> canLoad)
    {
        string[] required = architecture == Architecture.X64
            ? ["vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"]
            : ["vcruntime140.dll", "msvcp140.dll"];
        var missing = required.Where(name => !canLoad(name)).ToArray();
        if (missing.Length == 0)
        {
            return string.Empty;
        }

        var redist = architecture == Architecture.Arm64 ? "arm64" : "x64";
        return $" The Microsoft Visual C++ 2015-2022 Redistributable ({redist}) is required and {string.Join(", ", missing)} could not be loaded; install it from https://aka.ms/vs/17/release/vc_redist.{redist}.exe.";
    }}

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
