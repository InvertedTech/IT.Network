using System.Collections.Concurrent;

namespace IT.Identity.Trust;

/// <summary>A thread-safe set of peer IDs shared by the pinning and blocklist providers.</summary>
public abstract class PeerIdSetTrustProvider : IPeerTrustProvider
{
    private readonly ConcurrentDictionary<PeerId, byte> _ids = new();

    /// <summary>Creates the provider with initial peer IDs.</summary>
    protected PeerIdSetTrustProvider(IEnumerable<PeerId>? ids)
    {
        foreach (var id in ids ?? [])
        {
            Add(id);
        }
    }

    /// <summary>A snapshot of the peer IDs.</summary>
    public IReadOnlyCollection<PeerId> PeerIds => [.. _ids.Keys];

    /// <summary>Adds a peer ID; returns false if it was already present.</summary>
    public bool Add(PeerId id)
    {
        ArgumentNullException.ThrowIfNull(id);
        return _ids.TryAdd(id, 0);
    }

    /// <summary>Removes a peer ID; returns false if it was absent.</summary>
    public bool Remove(PeerId id)
    {
        ArgumentNullException.ThrowIfNull(id);
        return _ids.TryRemove(id, out _);
    }

    /// <inheritdoc />
    public abstract ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default);

    /// <inheritdoc />
    public ValueTask<bool> CommitAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default) => ValueTask.FromResult(true);

    /// <summary>Whether the set contains <paramref name="id"/>.</summary>
    protected bool Contains(PeerId id) => _ids.ContainsKey(id);
}

/// <summary>
/// Trusts explicitly pinned device peer IDs (for example from QR or invite pairing). Other peers are
/// <see cref="TrustLevel.Untrusted"/>. Pin a primary identity with <see cref="DelegationTrustProvider"/> instead.
/// </summary>
public sealed class PinnedTrustProvider(IEnumerable<PeerId>? pinned = null) : PeerIdSetTrustProvider(pinned)
{
    /// <inheritdoc />
    public override ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return ValueTask.FromResult(Contains(peer.PeerId)
            ? PeerTrustResult.Trusted("Pinned peer.")
            : PeerTrustResult.Untrusted("Peer is not pinned."));
    }
}

/// <summary>
/// Rejects blocked peer IDs: the device itself, or the primary identity of any delegation it presents (even an expired
/// or revoked one). Other peers are <see cref="TrustLevel.Untrusted"/>; combine with other providers.
/// </summary>
public sealed class BlocklistTrustProvider(IEnumerable<PeerId>? blocked = null) : PeerIdSetTrustProvider(blocked)
{
    /// <inheritdoc />
    public override ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (Contains(peer.PeerId))
        {
            return ValueTask.FromResult(PeerTrustResult.Rejected("Peer is blocked."));
        }

        return ValueTask.FromResult(peer.Delegation is { } d && Contains(d.Primary.PeerId)
            ? PeerTrustResult.Rejected("Delegating primary identity is blocked.")
            : PeerTrustResult.Untrusted("Peer is not blocked."));
    }
}
