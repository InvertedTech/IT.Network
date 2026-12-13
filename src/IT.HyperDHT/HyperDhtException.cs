using System.Runtime.InteropServices;

using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT;

/// <summary>The native error domain that defines the meaning of <see cref="HyperDhtException.NativeCode"/>.</summary>
public enum HyperDhtErrorDomain
{
    /// <summary>A connect completion code (<c>HYPERDHT_ERR_*</c>, described by <c>hyperdht_connect_strerror</c>).</summary>
    Connect,

    /// <summary>A query or storage completion status (described by <c>hyperdht_query_strerror</c>); 1 means too few nodes responded.</summary>
    Query,

    /// <summary>An immediate submission status of a native call (described by <c>hyperdht_call_strerror</c>).</summary>
    Call,

    /// <summary>A raw libuv status, for example from binding the socket (described by <c>hyperdht_system_strerror</c>).</summary>
    System,

    /// <summary>A stream write status: -1 closed, -2 not connected, -3 too large, -4 encryption failure.</summary>
    StreamWrite,

    /// <summary>A native call returned no object (for example <c>NULL</c> from a constructor) without a code.</summary>
    Unavailable,
}

/// <summary>A native HyperDHT operation reported an error. The native code and description are exposed unchanged.</summary>
public sealed class HyperDhtException : Exception
{
    /// <summary>Initializes a new instance with no message.</summary>
    public HyperDhtException()
    {
    }

    /// <summary>Initializes a new instance with the specified message.</summary>
    /// <param name="message">The diagnostic message.</param>
    public HyperDhtException(string message)
        : base(message)
    {
    }

    /// <summary>Initializes a new instance with the specified message and inner exception.</summary>
    /// <param name="message">The diagnostic message.</param>
    /// <param name="innerException">The underlying exception.</param>
    public HyperDhtException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    private HyperDhtException(string operation, HyperDhtErrorDomain domain, int nativeCode, string nativeMessage)
        : base($"{operation} failed ({domain} {nativeCode}): {nativeMessage}")
    {
        Operation = operation;
        Domain = domain;
        NativeCode = nativeCode;
        NativeMessage = nativeMessage;
    }

    /// <summary>The operation that failed, when known.</summary>
    public string? Operation { get; }

    /// <summary>The domain that defines <see cref="NativeCode"/>.</summary>
    public HyperDhtErrorDomain Domain { get; }

    /// <summary>The native error code as reported by hyperdht-cpp.</summary>
    public int NativeCode { get; }

    /// <summary>The native description of <see cref="NativeCode"/>, when available.</summary>
    public string? NativeMessage { get; }

    internal static unsafe HyperDhtException Create(string operation, HyperDhtErrorDomain domain, int code)
    {
        sbyte* text = domain switch
        {
            HyperDhtErrorDomain.Connect => HyperDhtNative.hyperdht_connect_strerror(code),
            HyperDhtErrorDomain.Query => HyperDhtNative.hyperdht_query_strerror(code),
            HyperDhtErrorDomain.Call => HyperDhtNative.hyperdht_call_strerror(code),
            HyperDhtErrorDomain.System => HyperDhtNative.hyperdht_system_strerror(code),
            _ => null,
        };

        var message = text is null ? DescribeWithoutNative(domain, code) : Marshal.PtrToStringUTF8((nint)text) ?? "unknown error";
        return new HyperDhtException(operation, domain, code, message);
    }

    private static string DescribeWithoutNative(HyperDhtErrorDomain domain, int code) => (domain, code) switch
    {
        (HyperDhtErrorDomain.StreamWrite, -1) => "stream is closed or not connected",
        (HyperDhtErrorDomain.StreamWrite, -2) => "stream is not connected",
        (HyperDhtErrorDomain.StreamWrite, -3) => "write exceeds the maximum atomic write size",
        (HyperDhtErrorDomain.StreamWrite, -4) => "encryption failed",
        (HyperDhtErrorDomain.Unavailable, _) => "the native call returned no object",
        _ => "unknown error",
    };
}
