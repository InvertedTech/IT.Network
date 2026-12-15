namespace IT.Network.Multiplexing;

/// <summary>Why a multiplexer operation failed.</summary>
public enum MultiplexerError
{
    /// <summary>The peer sent a malformed or invalid frame. The multiplexer is closed.</summary>
    ProtocolViolation,

    /// <summary>A configured bound was exceeded (frame size, channel count, queue length or similar).</summary>
    LimitExceeded,

    /// <summary>The peer rejected the channel open request.</summary>
    ChannelRejected,

    /// <summary>The channel is closed.</summary>
    ChannelClosed,

    /// <summary>The multiplexer is closed or failed.</summary>
    MultiplexerClosed,

    /// <summary>The peers do not share a compatible protocol version.</summary>
    NegotiationFailed,

    /// <summary>The underlying secure session failed.</summary>
    SessionFailed,

    /// <summary>
    /// The transport of a <see cref="ResumableSession"/> was lost and could not be recovered (recovery window expired or the
    /// responder no longer knows the session). Operations still awaiting a response have an unknown outcome; nothing was replayed.
    /// </summary>
    TransportLost,
}

/// <summary>A multiplexer, channel, stream or RPC failure.</summary>
public class MultiplexerException : IOException
{
    /// <summary>Creates an exception.</summary>
    public MultiplexerException(MultiplexerError error, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
    }

    /// <summary>The failure category.</summary>
    public MultiplexerError Error { get; }
}
