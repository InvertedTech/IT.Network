using System.Runtime.InteropServices;
using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT.Native;

/// <summary>A native hyperdht-cpp or libuv call reported an error.</summary>
public sealed class HyperDhtNativeException : Exception
{
    /// <summary>Initializes a new instance with no message.</summary>
    public HyperDhtNativeException()
    {
    }

    /// <summary>Initializes a new instance with the specified message.</summary>
    /// <param name="message">The diagnostic message.</param>
    public HyperDhtNativeException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance with the specified message and inner exception.</summary>
    /// <param name="message">The diagnostic message.</param>
    /// <param name="innerException">The underlying exception.</param>
    public HyperDhtNativeException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    private HyperDhtNativeException(string operation, int errorCode, string message)
        : base(message)
    {
        Operation = operation;
        ErrorCode = errorCode;
    }

    /// <summary>The native function that failed, when known.</summary>
    public string? Operation { get; }

    /// <summary>The native error code, or 0 when the failure was not reported as a code.</summary>
    public int ErrorCode { get; }

    internal static unsafe HyperDhtNativeException FromLibUv(string operation, int errorCode)
    {
        var name = Marshal.PtrToStringUTF8((nint)LibUvNative.uv_err_name(errorCode)) ?? "unknown";
        var text = Marshal.PtrToStringUTF8((nint)LibUvNative.uv_strerror(errorCode)) ?? "unknown error";
        return new HyperDhtNativeException(operation, errorCode, $"{operation} failed: {name} ({errorCode}): {text}");
    }

    internal static HyperDhtNativeException Failed(string operation, string reason) =>
        new(operation, 0, $"{operation} failed: {reason}");

    /// <summary>A raw libuv status returned through the hyperdht C API (for example <c>hyperdht_bind</c>).</summary>
    internal static unsafe HyperDhtNativeException FromSystem(string operation, int errorCode)
    {
        var text = Marshal.PtrToStringUTF8((nint)HyperDhtNative.hyperdht_system_strerror(errorCode)) ?? "unknown error";
        return new HyperDhtNativeException(operation, errorCode, $"{operation} failed ({errorCode}): {text}");
    }
}
