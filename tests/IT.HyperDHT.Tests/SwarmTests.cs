using System.Security.Cryptography;
using IT.Identity;
using IT.Network.Abstractions;
using IT.Network.Discovery;
using IT.Network.Security;
using IT.Network.Security.Tls;
using IT.Network.Swarm;

namespace IT.HyperDHT.Tests;

/// <summary>
/// Phase 5 discovery over the native HyperDHT on an isolated loopback testnet: IT.Network swarms find each other and
/// admit only PQC sessions, and legacy JS Hyperswarm peers interoperate at the raw discovery layer but are never admitted.
/// </summary>
public sealed class SwarmTests
{
    private const string HyperswarmVersion = "4.17.2";

    private static readonly SwarmOptions Options = new()
    {
        RefreshInterval = TimeSpan.FromHours(1),
        Session = SecureSessionOptions.Default with { HandshakeTimeout = TimeSpan.FromSeconds(10) },
    };

    private static CancellationToken Ct => NativeTestEnvironment.Ct;

    [Fact]
    public async Task Native_swarms_discover_each_other_and_admit_pqc_sessions()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(3);
        await using var a = new SwarmNode(network.Nodes[0]);
        await using var b = new SwarmNode(network.Nodes[1]);
        await using var c = new SwarmNode(network.Nodes[2]);
        var secret = DiscoveryTopics.GenerateSecret();
        var wrong = (byte[])secret.Clone();
        wrong[^1] ^= 1;

        await a.Swarm.JoinAsync(DiscoveryTopics.Private(secret), SwarmJoinMode.Server, Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);
        await c.Swarm.JoinAsync(DiscoveryTopics.Private(wrong), SwarmJoinMode.Client, Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);
        await b.Swarm.JoinAsync(DiscoveryTopics.Private(secret), SwarmJoinMode.Client, Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);

        await Eventually(() => a.PeerFor(b) is not null && b.PeerFor(a) is not null, "a and b admitted each other");
        var ba = b.PeerFor(a)!;
        var ab = a.PeerFor(b)!;
        Assert.True(ba.IsInitiator);
        Assert.Equal(a.Transport.LocalAddress, ba.RemoteAddress);
        Assert.Equal(b.Transport.LocalAddress, ab.RemoteAddress);
        Assert.Equal("SecP384r1MLKEM1024", ba.Parameters.KeyExchangeGroup);

        await ba.Stream.WriteAsync("over hyperdht"u8.ToArray(), Ct);
        await ba.Stream.FlushAsync(Ct);
        var buffer = new byte[13];
        await ab.Stream.ReadExactlyAsync(buffer, Ct).AsTask().WaitAsync(NativeTestEnvironment.Timeout, Ct);
        Assert.Equal("over hyperdht"u8.ToArray(), buffer);

        Assert.Empty(c.Swarm.Peers);
        Assert.Null(a.PeerFor(c));
    }

    [Fact]
    public async Task Peer_topic_resolution_connects_to_a_specific_identity()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(2);
        await using var a = new SwarmNode(network.Nodes[0]);
        await using var b = new SwarmNode(network.Nodes[1]);
        await b.Swarm.AnnounceSelfAsync(Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);

        var peer = await a.Swarm.ConnectToPeerAsync(b.Key.PeerId, new DhtPeerResolver(a.Transport), Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);
        Assert.Equal(b.Key.PeerId, peer.PeerId);
    }

    [Fact]
    public async Task Js_hyperswarm_server_is_found_by_raw_lookup_but_never_admitted()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        JsOracle.RequireOrSkip(HyperswarmVersion, "hyperswarm");
        await using var network = await TestNetwork.CreateAsync(2);
        var topic = DiscoveryTopics.Public("legacy interop " + Guid.NewGuid());
        var seed = RandomNumberGenerator.GetBytes(HyperDhtKeyPair.SeedLength);
        using var jsKey = HyperDhtKeyPair.FromSeed(seed);
        await using var js = JsOracle.StartScript("swarm-oracle.js", "hyperswarm", HyperswarmVersion, network.BootstrapEndPoint, "join", topic.ToString(), Convert.ToHexStringLower(seed), "server");
        var ready = await js.WaitForAsync("ready");
        Assert.Equal(HyperswarmVersion, ready.GetProperty("version").GetString());
        await js.WaitForAsync("joined");

        // Raw discovery interop: the JS announcement is visible through the IT.Network transport contract.
        await using var a = new SwarmNode(network.Nodes[0]);
        var found = await a.Transport.LookupAsync(topic, Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);
        Assert.Contains(HyperDhtPeerTransport.ToAddress(jsKey.PublicKey.Span), found);

        // The swarm dials it (classical Noise connects), the PQC handshake fails, and it is not admitted.
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Client, Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);
        var connection = await js.WaitForAsync("connection");
        Assert.Equal(Convert.ToHexStringLower(a.TransportKey.PublicKey.Span), connection.GetProperty("remotePublicKey").GetString());
        await js.WaitForAsync("connection-closed");
        await Eventually(() => a.Swarm.PendingDials == 0, "dial to finish");
        Assert.Empty(a.Swarm.Peers);
        Assert.Empty(a.Connected);
    }

    [Fact]
    public async Task Js_hyperswarm_client_finds_a_native_swarm_and_is_rejected()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        JsOracle.RequireOrSkip(HyperswarmVersion, "hyperswarm");
        await using var network = await TestNetwork.CreateAsync(2);
        var topic = DiscoveryTopics.Public("legacy interop " + Guid.NewGuid());
        await using var a = new SwarmNode(network.Nodes[0]);
        await a.Swarm.JoinAsync(topic, SwarmJoinMode.Server, Ct).WaitAsync(NativeTestEnvironment.Timeout, Ct);

        var seed = RandomNumberGenerator.GetBytes(HyperDhtKeyPair.SeedLength);
        await using var js = JsOracle.StartScript("swarm-oracle.js", "hyperswarm", HyperswarmVersion, network.BootstrapEndPoint, "join", topic.ToString(), Convert.ToHexStringLower(seed), "client");
        await js.WaitForAsync("ready");

        // JS finds the native announcement and connects over classical Noise; the PQC handshake fails on its greeting.
        var connection = await js.WaitForAsync("connection");
        Assert.Equal(Convert.ToHexStringLower(a.TransportKey.PublicKey.Span), connection.GetProperty("remotePublicKey").GetString());
        await js.WaitForAsync("connection-closed");
        await Task.Delay(500, Ct);
        Assert.Empty(a.Swarm.Peers);
        Assert.Empty(a.Connected);
    }

    private static async Task Eventually(Func<bool> condition, string what)
    {
        var deadline = DateTime.UtcNow + NativeTestEnvironment.Timeout;
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                Assert.Fail("Timed out waiting for: " + what);
            }

            await Task.Delay(50, Ct);
        }
    }

    private sealed class SwarmNode : IAsyncDisposable
    {
        public SwarmNode(HyperDhtNode node)
        {
            Key = IdentityKey.Generate();
            TransportKey = HyperDhtKeyPair.Generate();
            Transport = new HyperDhtPeerTransport(node, TransportKey);
            Swarm = new PeerSwarm(Transport, new TlsSecureSessionProvider(), Key, Options);
            Swarm.PeerConnected += (_, e) => Connected.Add(e.Peer);
        }

        public IdentityKey Key { get; }

        /// <summary>The HyperDHT transport key pair (classical routing identity, unrelated to <see cref="Key"/>).</summary>
        public HyperDhtKeyPair TransportKey { get; }

        public HyperDhtPeerTransport Transport { get; }

        public PeerSwarm Swarm { get; }

        public System.Collections.Concurrent.ConcurrentBag<SwarmPeer> Connected { get; } = [];

        public SwarmPeer? PeerFor(SwarmNode other) => Swarm.Peers.SingleOrDefault(p => p.PeerId.Equals(other.Key.PeerId));

        public async ValueTask DisposeAsync()
        {
            await Swarm.DisposeAsync().AsTask().WaitAsync(NativeTestEnvironment.Timeout);
            await Transport.DisposeAsync().AsTask().WaitAsync(NativeTestEnvironment.Timeout);
            TransportKey.Dispose();
            Key.Dispose();
        }
    }
}
