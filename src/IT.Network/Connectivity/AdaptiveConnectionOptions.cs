using IT.HyperDHT;
using IT.Network.Multiplexing;
using IT.Network.Security;

namespace IT.Network.Connectivity;

/// <summary>The network path carrying a connection's current transport.</summary>
public enum ConnectionPath
{
    /// <summary>A direct path between the peers (holepunched, LAN or publicly reachable).</summary>
    Direct = 0,

    /// <summary>A blind relay, which forwards encrypted packets it cannot read.</summary>
    Relayed = 1,
}

/// <summary>The kind of relay carrying a relayed path.</summary>
public enum RelayKind
{
    /// <summary>No relay chosen by this side: a direct path, or a relay chosen by the responder.</summary>
    None = 0,

    /// <summary>A dedicated relay from <see cref="AdaptiveConnectionOptions.Relays"/>.</summary>
    Dedicated = 1,

    /// <summary>A volunteer relay discovered on <see cref="VolunteerRelay.Topic"/>.</summary>
    Volunteer = 2,
}

/// <summary>Why <see cref="AdaptiveConnection.PathChanged"/> was raised.</summary>
public enum ConnectionPathChangeReason
{
    /// <summary>A replacement transport was attached after the previous one was lost.</summary>
    Recovered = 0,

    /// <summary>The connection moved to a direct transport opened by the background upgrade (a fresh hybrid handshake).</summary>
    Migrated = 1,

    /// <summary>The transport layer moved the relayed stream to a direct path in place (same secure session).</summary>
    TransportUpgraded = 2,
}

/// <summary>Data for <see cref="AdaptiveConnection.PathChanged"/>.</summary>
public sealed class ConnectionPathChangedEventArgs : EventArgs
{
    internal ConnectionPathChangedEventArgs(ConnectionPath path, int relayIndex, RelayKind relayKind, ConnectionPathChangeReason reason)
    {
        Path = path;
        RelayIndex = relayIndex;
        RelayKind = relayKind;
        Reason = reason;
    }

    /// <summary>The new path.</summary>
    public ConnectionPath Path { get; }

    /// <summary>
    /// The index in <see cref="AdaptiveConnectionOptions.Relays"/> of the dedicated relay in use, or -1 on a direct path, a
    /// volunteer relay or a relay chosen by the responder.
    /// </summary>
    public int RelayIndex { get; }

    /// <summary>The kind of relay in use.</summary>
    public RelayKind RelayKind { get; }

    /// <summary>The cause.</summary>
    public ConnectionPathChangeReason Reason { get; }
}

/// <summary>Data for <see cref="AdaptiveConnection.DirectUpgradeFailed"/>.</summary>
public sealed class DirectUpgradeFailedEventArgs : EventArgs
{
    internal DirectUpgradeFailedEventArgs(int attempt, TimeSpan nextAttemptIn, string errorType)
    {
        Attempt = attempt;
        NextAttemptIn = nextAttemptIn;
        ErrorType = errorType;
    }

    /// <summary>The 1-based attempt number since the connection was last on a direct path.</summary>
    public int Attempt { get; }

    /// <summary>The backoff before the next attempt.</summary>
    public TimeSpan NextAttemptIn { get; }

    /// <summary>The exception type name of the failure (no message, which may contain addresses).</summary>
    public string ErrorType { get; }
}

/// <summary>Options for <see cref="AdaptiveConnector"/>.</summary>
public sealed record AdaptiveConnectionOptions
{
    /// <summary>Default options: no relays, so only direct paths are used.</summary>
    public static AdaptiveConnectionOptions Default { get; } = new();

    /// <summary>
    /// Dedicated blind-relay public keys (32 bytes each), tried in order when no direct path is available. Empty disables
    /// relaying. Relays forward ciphertext only; the end-to-end PQC session is unchanged.
    /// </summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Relays { get; init; } = [];

    /// <summary>Time allowed for the transport connection on a direct attempt (holepunching included). Defaults to 15 s.</summary>
    public TimeSpan DirectConnectTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>Time allowed for the transport connection through one relay. Defaults to 20 s.</summary>
    public TimeSpan RelayConnectTimeout { get; init; } = TimeSpan.FromSeconds(20);

    /// <summary>
    /// Also try volunteer relays discovered on <see cref="VolunteerRelay.Topic"/>, after the dedicated relays. Defaults to
    /// false. Volunteers are strangers: they cannot read or alter payload (the hybrid session is end to end), but they see
    /// both peers' transport keys, addresses and traffic volume, and may drop traffic.
    /// </summary>
    public bool UseVolunteerRelays { get; init; }

    /// <summary>The most volunteer relays tried per connection attempt (1 to 16). Defaults to 3.</summary>
    public int MaxVolunteerRelays { get; init; } = 3;

    /// <summary>Retry direct paths in the background while relayed, and migrate when one succeeds. Defaults to true.</summary>
    public bool DirectUpgrade { get; init; } = true;

    /// <summary>The delay before the first background direct attempt; it doubles after each failure. Defaults to 30 s.</summary>
    public TimeSpan InitialUpgradeDelay { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>The longest delay between background direct attempts. Defaults to 15 minutes.</summary>
    public TimeSpan MaxUpgradeDelay { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>How often a relayed connection checks whether the transport upgraded itself in place. Defaults to 5 s.</summary>
    public TimeSpan PathCheckInterval { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>The native keep-alive of relay sessions, or null for the native default (5 s).</summary>
    public TimeSpan? RelayKeepAlive { get; init; }

    /// <summary>
    /// Optional hook run on the transport options of every attempt (initial, recovery and upgrade) before connecting; the
    /// options' <see cref="HyperDhtConnectOptions.RelayThrough"/> is set for relay attempts. Use it to change
    /// <see cref="HyperDhtConnectOptions.FastOpen"/> or <see cref="HyperDhtConnectOptions.LocalConnection"/>.
    /// </summary>
    public Action<HyperDhtConnectOptions>? ConfigureConnect { get; init; }

    /// <summary>Secure session options for every handshake.</summary>
    public SecureSessionOptions Security { get; init; } = SecureSessionOptions.Default;

    /// <summary>Resumable session bounds.</summary>
    public ResumableSessionOptions Session { get; init; } = ResumableSessionOptions.Default;

    /// <summary>The clock for upgrade backoff.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Relays);
        foreach (var relay in Relays)
        {
            if (relay.Length != HyperDhtKeyPair.PublicKeyLength)
            {
                throw new ArgumentException($"Every relay key is {HyperDhtKeyPair.PublicKeyLength} bytes.", nameof(Relays));
            }
        }

        if (DirectConnectTimeout <= TimeSpan.Zero || RelayConnectTimeout <= TimeSpan.Zero || PathCheckInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(DirectConnectTimeout), "Timeouts and intervals must be positive.");
        }

        if (InitialUpgradeDelay <= TimeSpan.Zero || MaxUpgradeDelay < InitialUpgradeDelay)
        {
            throw new ArgumentOutOfRangeException(nameof(InitialUpgradeDelay), "Upgrade delays must be positive and MaxUpgradeDelay at least InitialUpgradeDelay.");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(MaxVolunteerRelays, 1, nameof(MaxVolunteerRelays));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxVolunteerRelays, 16, nameof(MaxVolunteerRelays));
        ArgumentNullException.ThrowIfNull(Security);
        ArgumentNullException.ThrowIfNull(Session);
        ArgumentNullException.ThrowIfNull(TimeProvider);
    }
}
