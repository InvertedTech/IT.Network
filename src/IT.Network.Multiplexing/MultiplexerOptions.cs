namespace IT.Network.Multiplexing;

/// <summary>Bounds for a <see cref="Multiplexer"/>. Defaults were approved by the owner (docs/STATUS.md, Phase 6).</summary>
public sealed record MultiplexerOptions
{
    /// <summary>Largest Protomux frame payload accepted or sent (16 MiB - 1 at most, the 24-bit length limit).</summary>
    public const int MaxFramePayloadLimit = 0xFFFFFF;

    /// <summary>Default options.</summary>
    public static MultiplexerOptions Default { get; } = new();

    /// <summary>Largest frame payload (one Protomux message, excluding the 3-byte length prefix). Default 64 KiB.</summary>
    public int MaxFrameBytes { get; init; } = 64 * 1024;

    /// <summary>Most channels this side may have open or opening at once. Default 256.</summary>
    public int MaxChannels { get; init; } = 256;

    /// <summary>
    /// Most channel identifiers the peer may use for channels it opens; further peer-initiated opens are rejected. Opens
    /// that answer this side's own opens are bounded by <see cref="MaxChannels"/> instead. Default 64.
    /// </summary>
    public int MaxRemoteChannels { get; init; } = 64;

    /// <summary>Most peer-opened channels waiting for <see cref="ChannelListener.AcceptAsync"/>; further opens are rejected. Default 32.</summary>
    public int MaxPendingIncomingChannels { get; init; } = 32;

    /// <summary>Longest protocol name in UTF-8 bytes. Default 256.</summary>
    public int MaxProtocolNameBytes { get; init; } = 256;

    /// <summary>Longest channel identifier. Default 256 bytes.</summary>
    public int MaxChannelIdBytes { get; init; } = 256;

    /// <summary>Longest open handshake (also bounded by <see cref="MaxFrameBytes"/>). Default 16 KiB.</summary>
    public int MaxHandshakeBytes { get; init; } = 16 * 1024;

    /// <summary>
    /// Received payload bytes buffered per channel. A plain channel that exceeds it is closed
    /// (<see cref="ChannelCloseReason.ReceiveBufferOverflow"/>); stream and RPC channels are bounded by their own flow
    /// control. Must be at least <see cref="MaxFrameBytes"/>. Default 256 KiB.
    /// </summary>
    public int ChannelReceiveBufferBytes { get; init; } = 256 * 1024;

    /// <summary>Received messages buffered per channel; a plain channel that exceeds it is closed. Default 1024.</summary>
    public int ChannelReceiveBufferMessages { get; init; } = 1024;

    /// <summary>Application frames queued for sending before senders wait. Default 64.</summary>
    public int MaxQueuedSendFrames { get; init; } = 64;

    /// <summary>
    /// Control frames (open, close, reject) queued for sending; exceeding it fails the multiplexer because the peer is
    /// not reading. Default 1024.
    /// </summary>
    public int MaxQueuedControlFrames { get; init; } = 1024;

    /// <summary>How long disposal waits to send queued frames before closing the session. Default 2 seconds.</summary>
    public TimeSpan CloseTimeout { get; init; } = TimeSpan.FromSeconds(2);

    internal void Validate()
    {
        if (MaxFrameBytes is < 1024 or > MaxFramePayloadLimit ||
            MaxChannels < 1 || MaxRemoteChannels < 1 || MaxPendingIncomingChannels < 0 ||
            MaxProtocolNameBytes is < 1 or > 4096 || MaxChannelIdBytes is < 0 or > 4096 ||
            MaxHandshakeBytes < 0 ||
            ChannelReceiveBufferBytes < MaxFrameBytes || ChannelReceiveBufferMessages < 1 ||
            MaxQueuedSendFrames < 1 || MaxQueuedControlFrames < 1 ||
            CloseTimeout < TimeSpan.Zero || CloseTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(MultiplexerOptions), "Invalid multiplexer options.");
        }
    }
}
