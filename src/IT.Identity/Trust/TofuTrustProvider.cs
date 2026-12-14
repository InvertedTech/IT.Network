using System.Collections.Concurrent;

namespace IT.Identity.Trust;

/// <summary>Persists trust-on-first-use bindings from contact names to peer IDs.</summary>
public interface ITofuStore
{
    /// <summary>Returns the peer ID bound to <paramref name="contactName"/>, or null.</summary>
    ValueTask<PeerId?> GetAsync(string contactName, CancellationToken cancellationToken = default);

    /// <summary>Binds <paramref name="contactName"/> to <paramref name="peerId"/> if it is unbound; returns the bound peer ID.</summary>
    ValueTask<PeerId> GetOrAddAsync(string contactName, PeerId peerId, CancellationToken cancellationToken = default);

    /// <summary>Removes a binding (manual re-trust); returns false if none existed.</summary>
    ValueTask<bool> RemoveAsync(string contactName, CancellationToken cancellationToken = default);
}

/// <summary>An in-memory <see cref="ITofuStore"/>. Bindings are lost when the process exits.</summary>
public sealed class InMemoryTofuStore : ITofuStore
{
    private readonly ConcurrentDictionary<string, PeerId> _bindings = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask<PeerId?> GetAsync(string contactName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contactName);
        return ValueTask.FromResult(_bindings.TryGetValue(contactName, out var id) ? id : null);
    }

    /// <inheritdoc />
    public ValueTask<PeerId> GetOrAddAsync(string contactName, PeerId peerId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contactName);
        ArgumentNullException.ThrowIfNull(peerId);
        return ValueTask.FromResult(_bindings.GetOrAdd(contactName, peerId));
    }

    /// <inheritdoc />
    public ValueTask<bool> RemoveAsync(string contactName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contactName);
        return ValueTask.FromResult(_bindings.TryRemove(contactName, out _));
    }
}

/// <summary>
/// Trust on first use. The first device peer ID seen for a <see cref="AuthenticatedPeer.ContactName"/> is
/// <see cref="TrustLevel.Untrusted"/> and is bound to the name when the acceptance is committed; later connections with
/// the bound peer ID are <see cref="TrustLevel.Trusted"/>, and a different peer ID is <see cref="TrustLevel.Rejected"/>
/// until the binding is removed manually. Peers without a contact name are <see cref="TrustLevel.Untrusted"/>. Binding
/// happens only in <see cref="CommitAsync"/>, so a peer vetoed by another provider never claims a name, and a caller
/// that never commits never grants trust.
/// </summary>
/// <remarks>The first connection is not protected against an attacker who answers first.</remarks>
public sealed class TofuTrustProvider(ITofuStore store) : IPeerTrustProvider
{
    private readonly ITofuStore _store = store ?? throw new ArgumentNullException(nameof(store));

    /// <inheritdoc />
    public async ValueTask<PeerTrustResult> EvaluateAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (peer.ContactName is not { } name)
        {
            return PeerTrustResult.Untrusted("No contact name for trust on first use.");
        }

        var bound = await _store.GetAsync(name, cancellationToken).ConfigureAwait(false);
        if (bound is null)
        {
            return PeerTrustResult.Untrusted("First use of this contact name; bound on commit and trusted on later connections.");
        }

        return bound.Equals(peer.PeerId)
            ? PeerTrustResult.Trusted("Peer matches the trust-on-first-use binding.")
            : PeerTrustResult.Rejected("Peer identity differs from the trust-on-first-use binding; manual re-trust required.");
    }

    /// <inheritdoc />
    public async ValueTask<bool> CommitAsync(AuthenticatedPeer peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (peer.ContactName is not { } name)
        {
            return true;
        }

        var bound = await _store.GetOrAddAsync(name, peer.PeerId, cancellationToken).ConfigureAwait(false);
        return bound.Equals(peer.PeerId);
    }
}
