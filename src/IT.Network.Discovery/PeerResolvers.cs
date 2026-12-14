using IT.Identity;
using IT.Network.Abstractions;

namespace IT.Network.Discovery;

/// <summary>
/// A possible way to reach a peer. Candidates are hints: whoever answers at <see cref="Address"/> must still prove the
/// identity in the PQC handshake, and the trust policy still decides whether it is admitted.
/// </summary>
/// <param name="Peer">The identity the candidate is expected to authenticate as, or null if unknown (topic discovery).</param>
/// <param name="Address">The transport address to dial.</param>
/// <param name="Source">The resolver that produced the candidate, for diagnostics.</param>
/// <param name="Record">The verified contact record the address came from, or null for unsigned hints (for example DHT lookups).</param>
public sealed record PeerCandidate(PeerId? Peer, TransportAddress Address, string Source, ContactRecord? Record = null);

/// <summary>Finds transport addresses for a peer identity. Resolution is not authentication.</summary>
public interface IPeerResolver
{
    /// <summary>Resolver name for diagnostics.</summary>
    string Name { get; }

    /// <summary>Returns candidate addresses for <paramref name="peer"/>, best first. Returns an empty list if none are known.</summary>
    Task<IReadOnlyList<PeerCandidate>> ResolveAsync(PeerId peer, CancellationToken cancellationToken = default);
}

/// <summary>Queries resolvers in order and merges their candidates, dropping duplicate addresses.</summary>
public sealed class CompositePeerResolver : IPeerResolver
{
    private readonly IPeerResolver[] _resolvers;

    /// <summary>Creates a composite of <paramref name="resolvers"/>, queried in the given order.</summary>
    public CompositePeerResolver(params IPeerResolver[] resolvers)
    {
        ArgumentNullException.ThrowIfNull(resolvers);
        if (resolvers.Length == 0 || resolvers.Any(r => r is null))
        {
            throw new ArgumentException("At least one resolver is required.", nameof(resolvers));
        }

        _resolvers = [.. resolvers];
    }

    /// <inheritdoc />
    public string Name => "composite(" + string.Join(",", _resolvers.Select(r => r.Name)) + ")";

    /// <summary>
    /// Merges candidates from all resolvers. A failing resolver is skipped; if every resolver fails, an
    /// <see cref="AggregateException"/> with all failures is thrown.
    /// </summary>
    public async Task<IReadOnlyList<PeerCandidate>> ResolveAsync(PeerId peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        var results = new List<PeerCandidate>();
        var seen = new HashSet<TransportAddress>();
        List<Exception>? failures = null;
        foreach (var resolver in _resolvers)
        {
            IReadOnlyList<PeerCandidate> candidates;
            try
            {
                candidates = await resolver.ResolveAsync(peer, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                (failures ??= []).Add(ex);
                continue;
            }

            results.AddRange(candidates.Where(c => seen.Add(c.Address)));
        }

        if (failures is not null && failures.Count == _resolvers.Length)
        {
            throw new AggregateException("Every resolver failed.", failures);
        }

        return results;
    }
}

/// <summary>
/// Resolves a peer through the DHT: looks up the peer's topic (<see cref="DiscoveryTopics.ForPeer"/>). This works only for
/// peers that announce that topic. Anyone can announce any topic, so the results are unauthenticated hints.
/// </summary>
public sealed class DhtPeerResolver(IPeerTransport transport) : IPeerResolver
{
    private readonly IPeerTransport _transport = transport ?? throw new ArgumentNullException(nameof(transport));

    /// <summary>Maximum candidates returned.</summary>
    public int MaxCandidates { get; init; } = 16;

    /// <inheritdoc />
    public string Name => "dht-peer-topic";

    /// <inheritdoc />
    public async Task<IReadOnlyList<PeerCandidate>> ResolveAsync(PeerId peer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        var addresses = await _transport.LookupAsync(DiscoveryTopics.ForPeer(peer), cancellationToken).ConfigureAwait(false);
        return [.. addresses.Where(a => !a.Equals(_transport.LocalAddress)).Distinct().Take(MaxCandidates).Select(a => new PeerCandidate(peer, a, Name))];
    }
}
