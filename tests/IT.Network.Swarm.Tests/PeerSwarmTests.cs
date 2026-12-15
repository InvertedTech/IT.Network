using System.Collections.Concurrent;
using IT.Identity;
using IT.Identity.Trust;
using IT.Network.Abstractions;
using IT.Network.Discovery;
using IT.Network.Security;
using IT.Network.Security.Tls;

namespace IT.Network.Swarm.Tests;

internal sealed class TestNode : IAsyncDisposable
{
    private readonly bool _ownsKey;

    public TestNode(InMemoryNetwork network, SwarmOptions? options = null, IdentityKey? key = null, TimeProvider? time = null)
    {
        _ownsKey = key is null;
        Key = key ?? IdentityKey.Generate();
        Transport = network.CreateTransport();
        options ??= new SwarmOptions();
        options = options with { Session = options.Session with { HandshakeTimeout = TimeSpan.FromSeconds(10) } };
        Swarm = new PeerSwarm(Transport, new TlsSecureSessionProvider(), Key, options, time);
        Swarm.PeerConnected += (_, e) => Connected.Enqueue(e.Peer);
        Swarm.PeerDisconnected += (_, e) => Disconnected.Enqueue(e.Peer);
    }

    public IdentityKey Key { get; }

    public PeerId Id => Key.PeerId;

    public InMemoryTransport Transport { get; }

    public PeerSwarm Swarm { get; }

    public ConcurrentQueue<SwarmPeer> Connected { get; } = new();

    public ConcurrentQueue<SwarmPeer> Disconnected { get; } = new();

    public SwarmPeer? PeerFor(TestNode other) => Swarm.Peers.SingleOrDefault(p => p.PeerId.Equals(other.Id));

    public async ValueTask DisposeAsync()
    {
        await Swarm.DisposeAsync();
        await Transport.DisposeAsync();
        if (_ownsKey)
        {
            Key.Dispose();
        }
    }
}

internal sealed class RecordingPolicy : ISwarmPeerPolicy
{
    public Func<TransportAddress, bool> Dial { get; init; } = _ => true;

    public Func<AuthenticatedPeer, bool> Admit { get; init; } = _ => true;

    public ConcurrentQueue<(TransportAddress Address, Exception Error)> Failures { get; } = new();

    public ConcurrentQueue<PeerId> Disconnects { get; } = new();

    public bool ShouldDial(TransportAddress address, DiscoveryTopic topic) => Dial(address);

    public bool ShouldAdmit(AuthenticatedPeer peer, PeerTrustResult trust, TransportAddress address, bool isInitiator) => Admit(peer);

    public void OnConnectionFailed(TransportAddress address, Exception error) => Failures.Enqueue((address, error));

    public void OnPeerDisconnected(PeerId peer, TimeSpan connectedFor) => Disconnects.Enqueue(peer);
}

public sealed class PeerSwarmTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly SwarmOptions Manual = new() { RefreshInterval = TimeSpan.FromHours(1) };

    private static async Task Eventually(Func<bool> condition, string what)
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                Assert.Fail("Timed out waiting for: " + what);
            }

            await Task.Delay(20, Ct);
        }
    }

    // Lets background dials and handshakes that might (wrongly) admit a peer finish before asserting they did not.
    private static Task Settle(PeerSwarm swarm) => Eventually(() => swarm.PendingDials == 0, "dials to finish").ContinueWith(_ => Task.Delay(300, Ct), TaskScheduler.Default).Unwrap();

    private static async Task AssertConnectedPairAsync(TestNode a, TestNode b)
    {
        // After a simultaneous dial each side may briefly hold its own outgoing connection until the other side's
        // inbound handshake completes and the lower-peer-ID rule replaces one; wait for both to hold the same session.
        await Eventually(() => a.PeerFor(b) is { } x && b.PeerFor(a) is { } y && x.IsInitiator != y.IsInitiator, "both sides admitted the same connection");
        var ab = a.PeerFor(b)!;
        var ba = b.PeerFor(a)!;
        Assert.NotEqual(ab.IsInitiator, ba.IsInitiator);
        Assert.Equal("SecP384r1MLKEM1024", ab.Parameters.KeyExchangeGroup);
        Assert.Equal("SecP384r1MLKEM1024", ba.Parameters.KeyExchangeGroup);

        // The two sides hold the two ends of the same session.
        await ab.Stream.WriteAsync("ping"u8.ToArray(), Ct);
        await ab.Stream.FlushAsync(Ct);
        var buffer = new byte[4];
        await ba.Stream.ReadExactlyAsync(buffer, Ct);
        Assert.Equal("ping"u8.ToArray(), buffer);
    }

    [Fact]
    public async Task Public_topic_peers_find_each_other_and_admit_one_pqc_session()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual);
        await using var b = new TestNode(network, Manual);
        var topic = DiscoveryTopics.Public("phase5 public");

        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        await b.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await AssertConnectedPairAsync(a, b);
        Assert.Equal([topic], b.PeerFor(a)!.Topics);
        Assert.Empty(a.PeerFor(b)!.Topics);
        Assert.True(b.PeerFor(a)!.IsInitiator);
        Assert.Single(a.Connected);
        Assert.Single(b.Connected);
    }

    [Fact]
    public async Task Private_topic_requires_the_same_secret()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual);
        await using var b = new TestNode(network, Manual);
        await using var c = new TestNode(network, Manual);
        var secret = DiscoveryTopics.GenerateSecret();
        var wrong = (byte[])secret.Clone();
        wrong[0] ^= 1;

        await a.Swarm.JoinAsync(DiscoveryTopics.Private(secret), SwarmJoinMode.Both, Ct);
        await c.Swarm.JoinAsync(DiscoveryTopics.Private(wrong), SwarmJoinMode.Both, Ct);
        await b.Swarm.JoinAsync(DiscoveryTopics.Private(secret), SwarmJoinMode.Both, Ct);

        await AssertConnectedPairAsync(a, b);
        await Settle(c.Swarm);
        Assert.Empty(c.Swarm.Peers);
        Assert.Null(a.PeerFor(c));
        Assert.Equal(0, network.DialsTo(c.Transport.LocalAddress));
    }

    [Fact]
    public async Task Simultaneous_dials_converge_on_the_same_single_connection()
    {
        for (var round = 0; round < 5; round++)
        {
            var network = new InMemoryNetwork();
            await using var a = new TestNode(network, Manual);
            await using var b = new TestNode(network, Manual);
            var topic = DiscoveryTopics.Public("race " + round);

            // Both announce first, then both look up at the same time, so both dial.
            await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
            await b.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
            await Task.WhenAll(a.Swarm.JoinAsync(topic, SwarmJoinMode.Both, Ct), b.Swarm.JoinAsync(topic, SwarmJoinMode.Both, Ct));

            await Eventually(() => a.Swarm.PendingDials == 0 && b.Swarm.PendingDials == 0, "dials to finish");
            await AssertConnectedPairAsync(a, b);
            Assert.Single(a.Swarm.Peers);
            Assert.Single(b.Swarm.Peers);

            // Replaced connections raise a disconnect, so at most one admitted connection remains per side.
            Assert.Equal(1, a.Connected.Count - a.Disconnected.Count);
            Assert.Equal(1, b.Connected.Count - b.Disconnected.Count);
        }
    }

    [Fact]
    public async Task Unreachable_addresses_back_off_exponentially()
    {
        var network = new InMemoryNetwork();
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));
        var policy = new RecordingPolicy();
        var options = Manual with { InitialBackoff = TimeSpan.FromSeconds(10), MaxBackoff = TimeSpan.FromSeconds(30), BackoffJitter = 0, Policy = policy };
        await using var a = new TestNode(network, options, time: clock);
        var topic = DiscoveryTopics.Public("backoff");
        var dead = new TransportAddress("mem", [0xde, 0xad]);
        network.Announce(topic, dead);

        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await Settle(a.Swarm);
        Assert.Equal(1, network.DialsTo(dead));
        Assert.Single(policy.Failures);

        await a.Swarm.RefreshAsync(topic, Ct);
        await Settle(a.Swarm);
        Assert.Equal(1, network.DialsTo(dead));

        clock.Advance(TimeSpan.FromSeconds(11));
        await a.Swarm.RefreshAsync(topic, Ct);
        await Settle(a.Swarm);
        Assert.Equal(2, network.DialsTo(dead));

        // The second failure doubles the delay to 20 s.
        clock.Advance(TimeSpan.FromSeconds(11));
        await a.Swarm.RefreshAsync(topic, Ct);
        await Settle(a.Swarm);
        Assert.Equal(2, network.DialsTo(dead));

        clock.Advance(TimeSpan.FromSeconds(10));
        await a.Swarm.RefreshAsync(topic, Ct);
        await Settle(a.Swarm);
        Assert.Equal(3, network.DialsTo(dead));
    }

    [Fact]
    public async Task Legacy_raw_peers_are_never_admitted()
    {
        var network = new InMemoryNetwork();
        var policy = new RecordingPolicy();
        await using var a = new TestNode(network, Manual with { Policy = policy });
        await using var legacy = new LegacyPeer(network);
        var topic = DiscoveryTopics.Public("legacy");
        await legacy.Transport.AnnounceAsync(topic, Ct);

        // Outbound: the swarm dials the legacy peer, the PQC handshake fails and the address backs off.
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Both, Ct);
        await Eventually(() => !policy.Failures.IsEmpty, "dial failure");
        Assert.Equal(1, legacy.Accepted);
        Assert.IsType<SecureSessionException>(policy.Failures.Single().Error);

        // Inbound: a raw client connects and speaks something other than the PQC protocol.
        var raw = await network.ConnectAsync(legacy.Transport, a.Transport.LocalAddress, Ct);
        _ = LegacyPeer.GreetAndEchoAsync(raw.Stream, Ct).ContinueWith(_ => { }, TaskScheduler.Default);
        await Eventually(() => policy.Failures.Count >= 2, "inbound failure");

        Assert.Empty(a.Swarm.Peers);
        Assert.Empty(a.Connected);
    }

    [Fact]
    public async Task Another_device_with_the_same_identity_is_blocked_as_self()
    {
        var network = new InMemoryNetwork();
        using var key = IdentityKey.Generate();
        await using var a = new TestNode(network, Manual, key);
        await using var twin = new TestNode(network, Manual, key);
        var topic = DiscoveryTopics.Public("self");
        await twin.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Both, Ct);
        await Settle(a.Swarm);
        Assert.Equal(1, network.DialsTo(twin.Transport.LocalAddress));
        Assert.Equal(0, network.DialsTo(a.Transport.LocalAddress));

        // Blocked permanently: later refreshes do not dial it again.
        await a.Swarm.RefreshAsync(topic, Ct);
        await Settle(a.Swarm);
        Assert.Equal(1, network.DialsTo(twin.Transport.LocalAddress));
        Assert.Empty(a.Swarm.Peers);
        Assert.Empty(twin.Swarm.Peers);
    }

    [Fact]
    public async Task Ban_and_allow_lists_control_admission()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual);
        await using var b = new TestNode(network, Manual);
        await using var c = new TestNode(network, Manual);
        var topic = DiscoveryTopics.Public("lists");

        await a.Swarm.BanAsync(b.Id);
        await b.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await Settle(a.Swarm);
        Assert.Empty(a.Swarm.Peers);

        // TLS 1.3: the dialer evaluates trust after its handshake completed, so the responder may briefly admit it; the
        // aborted session ends at the responder's first read.
        foreach (var transient in b.Swarm.Peers)
        {
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                if (await transient.Stream.ReadAsync(new byte[1], Ct) == 0)
                {
                    throw new EndOfStreamException();
                }
            });
        }

        await Eventually(() => b.Swarm.Peers.Count == 0, "transient admission to end");
        Assert.True(a.Swarm.Unban(b.Id));
        await c.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);

        // b failed once, so wait out its backoff with an explicit connect through the record-less resolver.
        await a.Swarm.ConnectToPeerAsync(b.Id, new FixedResolver(b), Ct);
        await a.Swarm.RefreshAsync(topic, Ct);
        await Eventually(() => a.Swarm.Peers.Count == 2, "a connected to b and c");

        await a.Swarm.SetAllowListAsync([c.Id]);
        Assert.Equal([c.Id], a.Swarm.Peers.Select(p => p.PeerId));
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.Swarm.ConnectToPeerAsync(b.Id, new FixedResolver(b), Ct));

        await a.Swarm.BanAsync(c.Id);
        Assert.Empty(a.Swarm.Peers);
        Assert.Equal(2, a.Disconnected.Count);
    }

    [Fact]
    public async Task Peer_limit_and_policy_hooks_are_enforced()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual with { MaxPeers = 1 });
        await using var b = new TestNode(network, Manual);
        await using var c = new TestNode(network, Manual);
        var topic = DiscoveryTopics.Public("limit");
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        await b.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await Eventually(() => a.Swarm.Peers.Count == 1, "first peer");
        await c.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await Settle(c.Swarm);
        await Task.Delay(300, Ct);
        Assert.Single(a.Swarm.Peers);
        Assert.Null(c.PeerFor(a));

        var admitted = 0;
        var refusing = new RecordingPolicy { Admit = _ => Interlocked.Increment(ref admitted) < 0 };
        await using var d = new TestNode(network, Manual with { Policy = refusing });
        await using var f = new TestNode(network, Manual);
        var policyTopic = DiscoveryTopics.Public("policy");
        await f.Swarm.JoinAsync(policyTopic, SwarmJoinMode.Server, Ct);
        await d.Swarm.JoinAsync(policyTopic, SwarmJoinMode.Client, Ct);
        await Settle(d.Swarm);
        Assert.Equal(1, Volatile.Read(ref admitted));
        Assert.Empty(d.Swarm.Peers);
        Assert.Empty(d.Connected);

        var noDial = new RecordingPolicy { Dial = _ => false };
        await using var e = new TestNode(network, Manual with { Policy = noDial });
        var before = network.DialsTo(a.Transport.LocalAddress);
        await e.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await Settle(e.Swarm);
        Assert.Equal(before, network.DialsTo(a.Transport.LocalAddress));
    }

    [Fact]
    public async Task Trust_provider_rejection_prevents_admission()
    {
        var network = new InMemoryNetwork();
        var reject = PeerTrustProviders.FromDelegate((_, _) => ValueTask.FromResult(PeerTrustResult.Rejected("test")));
        var options = Manual with { Session = SecureSessionOptions.Default with { TrustProvider = reject } };
        await using var a = new TestNode(network, options);
        await using var b = new TestNode(network, Manual);
        var topic = DiscoveryTopics.Public("trust");
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        await b.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await Settle(b.Swarm);
        await Task.Delay(300, Ct);
        Assert.Empty(a.Swarm.Peers);
        Assert.Empty(a.Connected);
    }

    [Fact]
    public async Task Leave_withdraws_the_announcement_but_keeps_connections()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual);
        await using var b = new TestNode(network, Manual);
        var topic = DiscoveryTopics.Public("leave");
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        await b.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        await AssertConnectedPairAsync(a, b);

        await a.Swarm.LeaveAsync(topic, Ct);
        await b.Swarm.LeaveAsync(topic, Ct);
        Assert.Empty(network.Lookup(topic));
        Assert.Empty(a.Swarm.Topics);
        Assert.Empty(b.PeerFor(a)!.Topics);
        Assert.NotNull(a.PeerFor(b));
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.Swarm.RefreshAsync(topic, Ct));
    }

    [Fact]
    public async Task Dropping_server_mode_withdraws_the_announcement()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual);
        var topic = DiscoveryTopics.Public("mode change");
        var other = DiscoveryTopics.Public("mode change, disposed");
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Both, Ct);
        await a.Swarm.JoinAsync(other, SwarmJoinMode.Server, Ct);
        Assert.Contains(a.Transport.LocalAddress, network.Lookup(topic));

        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct);
        Assert.Empty(network.Lookup(topic));
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        Assert.Contains(a.Transport.LocalAddress, network.Lookup(topic));

        await a.Swarm.JoinAsync(other, SwarmJoinMode.Client, Ct);
        await a.Swarm.JoinAsync(other, SwarmJoinMode.Both, Ct);
        await a.Swarm.DisposeAsync();
        Assert.Empty(network.Lookup(topic));
        Assert.Empty(network.Lookup(other));
    }

    [Fact]
    public async Task Connect_to_peer_uses_contact_records_and_pins_the_identity()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual);
        await using var b = new TestNode(network, Manual);
        await using var impostor = new TestNode(network, Manual);
        await b.Swarm.JoinAsync(DiscoveryTopics.Public("anything"), SwarmJoinMode.Server, Ct);
        await impostor.Swarm.JoinAsync(DiscoveryTopics.Public("other"), SwarmJoinMode.Server, Ct);

        // A record that lists the impostor's address first: the pinned handshake rejects it and falls through to b.
        var now = DateTimeOffset.UtcNow;
        var record = ContactRecord.Create(b.Key, 1, [ToContact(impostor.Transport.LocalAddress), ToContact(b.Transport.LocalAddress)], now, now.AddHours(1));
        var store = new ContactRecordStore();
        Assert.Equal(ContactRecordAddResult.Added, store.Add(record.Encode()));

        var peer = await a.Swarm.ConnectToPeerAsync(b.Id, store, Ct);
        Assert.Equal(b.Id, peer.PeerId);
        Assert.Equal(b.Transport.LocalAddress, peer.RemoteAddress);
        Assert.Same(peer, await a.Swarm.ConnectToPeerAsync(b.Id, store, Ct));
        Assert.Empty(impostor.Swarm.Peers);

        using var unknown = IdentityKey.Generate();
        await Assert.ThrowsAsync<IOException>(() => a.Swarm.ConnectToPeerAsync(unknown.PeerId, store, Ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.Swarm.ConnectToPeerAsync(a.Id, store, Ct));
    }

    [Fact]
    public async Task Peers_announcing_themselves_are_reachable_through_the_dht_resolver()
    {
        var network = new InMemoryNetwork();
        await using var a = new TestNode(network, Manual);
        await using var b = new TestNode(network, Manual);
        await b.Swarm.AnnounceSelfAsync(Ct);
        var peer = await a.Swarm.ConnectToPeerAsync(b.Id, new DhtPeerResolver(a.Transport), Ct);
        Assert.Equal(b.Id, peer.PeerId);
    }

    [Fact]
    public async Task Disconnects_are_reported_once_and_dispose_cleans_up()
    {
        var network = new InMemoryNetwork();
        var policy = new RecordingPolicy();
        await using var a = new TestNode(network, Manual with { Policy = policy });
        var b = new TestNode(network, Manual);
        var topic = DiscoveryTopics.Public("dispose");
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct);
        await b.Swarm.JoinAsync(topic, SwarmJoinMode.Both, Ct);
        await AssertConnectedPairAsync(a, b);
        var ab = a.PeerFor(b)!;

        await b.DisposeAsync();
        Assert.Empty(b.Swarm.Peers);
        Assert.Single(b.Disconnected);
        Assert.DoesNotContain(b.Transport.LocalAddress, network.Lookup(topic));

        // a notices when it reads the end of the session.
        var buffer = new byte[16];
        try
        {
            while (await ab.Stream.ReadAsync(buffer, Ct) > 0)
            {
            }
        }
        catch (Exception ex) when (ex is IOException or SecureSessionException)
        {
        }

        await ab.Completion.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        Assert.Empty(a.Swarm.Peers);
        Assert.Single(a.Disconnected);
        Assert.Equal([b.Id], policy.Disconnects);
        await ab.DisposeAsync();
        Assert.Single(a.Disconnected);

        await a.Swarm.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => a.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct));
    }

    [Fact]
    public void Invalid_options_are_rejected()
    {
        var network = new InMemoryNetwork();
        using var key = IdentityKey.Generate();
        var transport = network.CreateTransport();
        var provider = new TlsSecureSessionProvider();
        Assert.Throws<ArgumentOutOfRangeException>(() => new PeerSwarm(transport, provider, key, new SwarmOptions { MaxPeers = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PeerSwarm(transport, provider, key, new SwarmOptions { BackoffJitter = 1.5 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PeerSwarm(transport, provider, key, new SwarmOptions { InitialBackoff = TimeSpan.FromMinutes(10) }));
    }

    private static ContactAddress ToContact(TransportAddress address) => new(address.Scheme, address.Value.Span);

    private sealed class FixedResolver(TestNode node) : IPeerResolver
    {
        public string Name => "fixed";

        public Task<IReadOnlyList<PeerCandidate>> ResolveAsync(PeerId peer, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<PeerCandidate>>([new PeerCandidate(peer, node.Transport.LocalAddress, Name)]);
    }
}
