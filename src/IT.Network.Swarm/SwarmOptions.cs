using IT.Identity;
using IT.Identity.Trust;
using IT.Network.Abstractions;
using IT.Network.Security;

namespace IT.Network.Swarm;

/// <summary>How a swarm participates in a topic.</summary>
[Flags]
public enum SwarmJoinMode
{
    /// <summary>Look up the topic and dial the peers found.</summary>
    Client = 1,

    /// <summary>Announce this swarm under the topic and accept connections.</summary>
    Server = 2,

    /// <summary>Both.</summary>
    Both = Client | Server,
}

/// <summary>
/// Peer selection and reputation hooks. Every method has a permissive default; override the ones you need. Methods are
/// called concurrently and must be fast and thread-safe.
/// </summary>
public interface ISwarmPeerPolicy
{
    /// <summary>Called before dialing an address found under <paramref name="topic"/>. Return false to skip it this round.</summary>
    bool ShouldDial(TransportAddress address, DiscoveryTopic topic) => true;

    /// <summary>
    /// Called after the PQC handshake and trust evaluation succeeded, before the peer is admitted. Return false to drop
    /// the connection (for example based on reputation).
    /// </summary>
    bool ShouldAdmit(AuthenticatedPeer peer, PeerTrustResult trust, TransportAddress address, bool isInitiator) => true;

    /// <summary>Called when a dial or inbound handshake fails, for reputation tracking. The exception is never null.</summary>
    void OnConnectionFailed(TransportAddress address, Exception error)
    {
    }

    /// <summary>Called once when an admitted peer's connection ends.</summary>
    void OnPeerDisconnected(PeerId peer, TimeSpan connectedFor)
    {
    }
}

/// <summary>Swarm limits, timers and policy. Defaults are conservative proposals, not tuned production thresholds.</summary>
public sealed record SwarmOptions
{
    /// <summary>Default options.</summary>
    public static SwarmOptions Default { get; } = new();

    /// <summary>
    /// Session policy for every connection. Its <see cref="SecureSessionOptions.TrustProvider"/> decides which
    /// authenticated peers are admitted (topic peers are not pinned in advance); its
    /// <see cref="SecureSessionOptions.RemoteEndpoint"/> is replaced per connection.
    /// </summary>
    public SecureSessionOptions Session { get; init; } = SecureSessionOptions.Default;

    /// <summary>Maximum admitted peers. Default 64.</summary>
    public int MaxPeers { get; init; } = 64;

    /// <summary>Maximum outbound dials (transport connect plus handshake) in progress. Default 8.</summary>
    public int MaxConcurrentDials { get; init; } = 8;

    /// <summary>Maximum queued outbound dials, including those in progress. Default 64.</summary>
    public int MaxPendingDials { get; init; } = 64;

    /// <summary>Maximum inbound handshakes in progress; further inbound connections are dropped. Default 16.</summary>
    public int MaxConcurrentInboundHandshakes { get; init; } = 16;

    /// <summary>Maximum time for one outbound transport connect plus handshake. Default 30 seconds.</summary>
    public TimeSpan DialTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Interval between topic refreshes (re-announce and lookup). Default 5 minutes; it must stay below the transport's
    /// announcement lifetime (20 minutes for HyperDHT).
    /// </summary>
    public TimeSpan RefreshInterval { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Delay before redialing an address after its first failure; doubles per consecutive failure. Default 1 second.</summary>
    public TimeSpan InitialBackoff { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Maximum redial delay. Default 5 minutes.</summary>
    public TimeSpan MaxBackoff { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Fraction (0 to 1) of each backoff delay that is randomly removed, to spread retries. Default 0.25.</summary>
    public double BackoffJitter { get; init; } = 0.25;

    /// <summary>Maximum addresses tracked for backoff; the entries due soonest are forgotten first. Default 4096.</summary>
    public int MaxTrackedAddresses { get; init; } = 4096;

    /// <summary>Maximum addresses considered from one lookup. Default 256.</summary>
    public int MaxLookupResults { get; init; } = 256;

    /// <summary>Peer selection and reputation hooks, or null for the permissive defaults.</summary>
    public ISwarmPeerPolicy? Policy { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Session);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxPeers, 1, nameof(MaxPeers));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxConcurrentDials, 1, nameof(MaxConcurrentDials));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxPendingDials, MaxConcurrentDials, nameof(MaxPendingDials));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxConcurrentInboundHandshakes, 1, nameof(MaxConcurrentInboundHandshakes));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(DialTimeout, TimeSpan.Zero, nameof(DialTimeout));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(RefreshInterval, TimeSpan.Zero, nameof(RefreshInterval));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(InitialBackoff, TimeSpan.Zero, nameof(InitialBackoff));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxBackoff, InitialBackoff, nameof(MaxBackoff));
        if (BackoffJitter is < 0 or > 1 || double.IsNaN(BackoffJitter))
        {
            throw new ArgumentOutOfRangeException(nameof(BackoffJitter), "Jitter must be between 0 and 1.");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(MaxTrackedAddresses, 1, nameof(MaxTrackedAddresses));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxLookupResults, 1, nameof(MaxLookupResults));
    }
}
