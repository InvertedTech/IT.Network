using IT.Identity;
using IT.Network.Abstractions;

namespace IT.Network.Discovery.Tests;

public sealed class PeerResolverTests
{
    private static TransportAddress Address(byte b) => new("hyperdht", Enumerable.Repeat(b, 32).ToArray());

    [Fact]
    public async Task Dht_resolver_looks_up_the_peer_topic_and_skips_itself()
    {
        using var key = IdentityKey.Generate();
        var transport = new LookupOnlyTransport(Address(9));
        transport.Topics[DiscoveryTopics.ForPeer(key.PeerId)] = [Address(1), Address(9), Address(1), Address(2)];
        var candidates = await new DhtPeerResolver(transport).ResolveAsync(key.PeerId, TestContext.Current.CancellationToken);
        Assert.Equal([Address(1), Address(2)], candidates.Select(c => c.Address));
        Assert.All(candidates, c => Assert.Equal(key.PeerId, c.Peer));
        Assert.All(candidates, c => Assert.Null(c.Record));
    }

    [Fact]
    public async Task Dht_resolver_is_bounded()
    {
        using var key = IdentityKey.Generate();
        var transport = new LookupOnlyTransport(Address(0));
        transport.Topics[DiscoveryTopics.ForPeer(key.PeerId)] = [.. Enumerable.Range(1, 40).Select(i => Address((byte)i))];
        var resolver = new DhtPeerResolver(transport) { MaxCandidates = 4 };
        Assert.Equal(4, (await resolver.ResolveAsync(key.PeerId, TestContext.Current.CancellationToken)).Count);
    }

    [Fact]
    public async Task Composite_merges_in_order_and_tolerates_partial_failure()
    {
        using var key = IdentityKey.Generate();
        var first = new StaticResolver("first", Address(1), Address(2));
        var failing = new StaticResolver("failing") { Failure = new IOException("down") };
        var second = new StaticResolver("second", Address(2), Address(3));
        var candidates = await new CompositePeerResolver(first, failing, second).ResolveAsync(key.PeerId, TestContext.Current.CancellationToken);
        Assert.Equal([Address(1), Address(2), Address(3)], candidates.Select(c => c.Address));
        Assert.Equal(["first", "first", "second"], candidates.Select(c => c.Source));

        var all = new CompositePeerResolver(failing, new StaticResolver("x") { Failure = new IOException("x") });
        var error = await Assert.ThrowsAsync<AggregateException>(() => all.ResolveAsync(key.PeerId, TestContext.Current.CancellationToken));
        Assert.Equal(2, error.InnerExceptions.Count);
        Assert.Throws<ArgumentException>(() => new CompositePeerResolver());
    }

    private sealed class StaticResolver(string name, params TransportAddress[] addresses) : IPeerResolver
    {
        public Exception? Failure { get; init; }

        public string Name => name;

        public Task<IReadOnlyList<PeerCandidate>> ResolveAsync(PeerId peer, CancellationToken cancellationToken = default) =>
            Failure is not null
                ? Task.FromException<IReadOnlyList<PeerCandidate>>(Failure)
                : Task.FromResult<IReadOnlyList<PeerCandidate>>([.. addresses.Select(a => new PeerCandidate(peer, a, name))]);
    }

    private sealed class LookupOnlyTransport(TransportAddress local) : IPeerTransport
    {
        public Dictionary<DiscoveryTopic, TransportAddress[]> Topics { get; } = [];

        public string Name => "lookup-only";

        public TransportAddress LocalAddress => local;

        public Task<IReadOnlyList<TransportAddress>> LookupAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<TransportAddress>>(Topics.TryGetValue(topic, out var found) ? found : []);

        public Task StartListeningAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ValueTask<TransportConnection> AcceptAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<TransportConnection> ConnectAsync(TransportAddress remote, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task AnnounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task UnannounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
