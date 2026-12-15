using Microsoft.Extensions.Logging;

namespace IT.HyperDHT;

/// <summary>
/// Structured log messages. Never log secret keys or stream contents. Public keys are logged as an 8-hex-digit
/// prefix, and peer addresses only at Debug level.
/// </summary>
internal static partial class HyperDhtLog
{
    [LoggerMessage(EventId = 1, Level = LogLevel.Information, Message = "HyperDHT node started (network {Network}, port {Port}, bootstrap nodes {BootstrapCount}).")]
    public static partial void NodeStarted(ILogger logger, string network, ushort port, int bootstrapCount);

    [LoggerMessage(EventId = 2, Level = LogLevel.Information, Message = "HyperDHT node stopped.")]
    public static partial void NodeStopped(ILogger logger);

    [LoggerMessage(EventId = 3, Level = LogLevel.Error, Message = "A native callback failed in {Callback}.")]
    public static partial void CallbackFailed(ILogger logger, string callback, Exception exception);

    [LoggerMessage(EventId = 4, Level = LogLevel.Information, Message = "Listening as {PublicKeyPrefix}.")]
    public static partial void Listening(ILogger logger, string publicKeyPrefix);

    [LoggerMessage(EventId = 5, Level = LogLevel.Debug, Message = "Connected to {PublicKeyPrefix} at {RemoteEndPoint} (initiator {IsInitiator}).")]
    public static partial void StreamOpened(ILogger logger, string publicKeyPrefix, string? remoteEndPoint, bool isInitiator);

    [LoggerMessage(EventId = 6, Level = LogLevel.Warning, Message = "Accept backlog full; aborted incoming connection from {PublicKeyPrefix}.")]
    public static partial void BacklogFull(ILogger logger, string publicKeyPrefix);

    [LoggerMessage(EventId = 7, Level = LogLevel.Debug, Message = "Discarded a malformed {Query} reply.")]
    public static partial void MalformedReply(ILogger logger, string query);

    [LoggerMessage(EventId = 8, Level = LogLevel.Warning, Message = "Server close failed.")]
    public static partial void ServerCloseFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 9, Level = LogLevel.Debug, Message = "Relay refused a session from {PublicKeyPrefix} (native {Code}).")]
    public static partial void RelaySessionRefused(ILogger logger, string publicKeyPrefix, int code);

    [LoggerMessage(EventId = 10, Level = LogLevel.Information, Message = "Relay listening as {PublicKeyPrefix}.")]
    public static partial void RelayListening(ILogger logger, string publicKeyPrefix);
    public static string KeyPrefix(ReadOnlySpan<byte> publicKey) =>
        Convert.ToHexStringLower(publicKey[..Math.Min(4, publicKey.Length)]);
}
