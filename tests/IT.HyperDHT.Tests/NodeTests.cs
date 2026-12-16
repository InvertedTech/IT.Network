using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace IT.HyperDHT.Tests;

public sealed class KeyPairTests
{
    [Fact]
    public void Seed_derivation_is_deterministic_and_secret_key_round_trips()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var seed = RandomNumberGenerator.GetBytes(HyperDhtKeyPair.SeedLength);
        using var first = HyperDhtKeyPair.FromSeed(seed);
        using var second = HyperDhtKeyPair.FromSeed(seed);
        Assert.Equal(first.PublicKey.ToArray(), second.PublicKey.ToArray());

        var secret = new byte[HyperDhtKeyPair.SecretKeyLength];
        first.ExportSecretKey(secret);
        using var imported = HyperDhtKeyPair.FromSecretKey(secret);
        Assert.Equal(first.PublicKey.ToArray(), imported.PublicKey.ToArray());

        secret[^1] ^= 1;
        Assert.Throws<ArgumentException>(() => HyperDhtKeyPair.FromSecretKey(secret));
    }

    [Fact]
    public void Generated_key_pairs_differ_and_hash_is_blake2b_256()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        using var a = HyperDhtKeyPair.Generate();
        using var b = HyperDhtKeyPair.Generate();
        Assert.NotEqual(a.PublicKey.ToArray(), b.PublicKey.ToArray());

        // BLAKE2b-256("") from RFC 7693 reference implementations.
        Assert.Equal(
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
            Convert.ToHexStringLower(HyperDhtNode.Hash([])));
    }

    [Fact]
    public void Disposed_key_pair_rejects_use()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var keyPair = HyperDhtKeyPair.Generate();
        keyPair.Dispose();
        Assert.Throws<ObjectDisposedException>(() => keyPair.ExportSeed(new byte[HyperDhtKeyPair.SeedLength]));
    }
}

public sealed class NodeTests
{
    private static readonly TimeSpan Timeout = NativeTestEnvironment.Timeout;

    private static CancellationToken Ct => NativeTestEnvironment.Ct;

    [Fact]
    public async Task Streams_carry_bytes_both_ways_and_close_gracefully()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 2);
        using var serverKey = HyperDhtKeyPair.Generate();
        await using var server = await network.Nodes[0].ListenAsync(serverKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);

        var accept = server.AcceptAsync(Ct).AsTask();
        await using var client = await network.Nodes[1].ConnectAsync(serverKey.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        await using var accepted = await accept.WaitAsync(Timeout, Ct);

        Assert.True(client.IsInitiator);
        Assert.False(accepted.IsInitiator);
        Assert.Equal(serverKey.PublicKey.ToArray(), client.RemotePublicKey.ToArray());
        Assert.Equal(network.Nodes[1].DefaultPublicKey.ToArray(), accepted.RemotePublicKey.ToArray());
        Assert.Equal(client.HandshakeHash.ToArray(), accepted.HandshakeHash.ToArray());
        Assert.Equal(HyperDhtStreamPath.Direct, await client.GetPathAsync(Ct));
        Assert.Equal(HyperDhtStreamPath.Direct, await accepted.GetPathAsync(Ct));

        // Larger than the 1 MiB pause threshold and many write chunks, to exercise both flow-control paths.
        var payload = RandomNumberGenerator.GetBytes((4 * 1024 * 1024) + 123);
        var send = Task.Run(async () =>
        {
            await client.WriteAsync(payload, Ct);
            await client.FlushAsync(Ct);
        }, Ct);
        var received = await ReadExactlyAsync(accepted, payload.Length).WaitAsync(Timeout, Ct);
        await send.WaitAsync(Timeout, Ct);
        Assert.True(payload.AsSpan().SequenceEqual(received));

        var reply = Encoding.UTF8.GetBytes("pong");
        await accepted.WriteAsync(reply, Ct);
        await accepted.CloseAsync(Ct).WaitAsync(Timeout, Ct);

        Assert.Equal(reply, await ReadExactlyAsync(client, reply.Length).WaitAsync(Timeout, Ct));
        Assert.Equal(0, await client.ReadAsync(new byte[1], Ct).AsTask().WaitAsync(Timeout, Ct));
        await client.Completion.WaitAsync(Timeout, Ct);
        Assert.True(client.IsClosed);
        await Assert.ThrowsAsync<IOException>(() => client.GetPathAsync(Ct));
    }

    [Fact]
    public async Task Disposing_a_stream_aborts_the_peer()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 2);
        using var serverKey = HyperDhtKeyPair.Generate();
        await using var server = await network.Nodes[0].ListenAsync(serverKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);

        var accept = server.AcceptAsync(Ct).AsTask();
        var client = await network.Nodes[1].ConnectAsync(serverKey.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        await using var accepted = await accept.WaitAsync(Timeout, Ct);

        await client.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        Assert.True(client.IsClosed);
        Assert.Equal(0, await accepted.ReadAsync(new byte[1], Ct).AsTask().WaitAsync(Timeout, Ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.WriteAsync(new byte[1], Ct).AsTask());
    }

    [Fact]
    public async Task Firewall_rejection_fails_the_connect()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 2);
        using var serverKey = HyperDhtKeyPair.Generate();
        var seen = 0;
        var options = new HyperDhtServerOptions
        {
            Firewall = request =>
            {
                Interlocked.Increment(ref seen);
                return false;
            },
        };
        await using var server = await network.Nodes[0].ListenAsync(serverKey, options, Ct).WaitAsync(Timeout, Ct);

        var error = await Assert.ThrowsAsync<HyperDhtException>(() => network.Nodes[1].ConnectAsync(serverKey.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct));
        Assert.Equal(HyperDhtErrorDomain.Connect, error.Domain);
        Assert.True(Volatile.Read(ref seen) > 0);
    }

    [Fact]
    public async Task Connecting_to_an_unknown_key_fails()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 1);
        using var nobody = HyperDhtKeyPair.Generate();

        var error = await Assert.ThrowsAsync<HyperDhtException>(() => network.Nodes[0].ConnectAsync(nobody.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct));
        Assert.Equal(HyperDhtErrorDomain.Connect, error.Domain);
    }

    [Fact]
    public async Task Announce_lookup_find_peer_and_unannounce()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 2);
        using var peerKey = HyperDhtKeyPair.Generate();
        var topic = HyperDhtNode.Hash(Encoding.UTF8.GetBytes("it-network-test-topic-" + Guid.NewGuid()));

        await network.Nodes[0].AnnounceAsync(topic, peerKey, Ct).WaitAsync(Timeout, Ct);
        var replies = await network.Nodes[1].LookupAsync(topic, Ct).WaitAsync(Timeout, Ct);
        Assert.Contains(replies.SelectMany(r => r.Peers), p => p.PublicKey.Span.SequenceEqual(peerKey.PublicKey.Span));

        using var serverKey = HyperDhtKeyPair.Generate();
        await using (var server = await network.Nodes[0].ListenAsync(serverKey, cancellationToken: Ct).WaitAsync(Timeout, Ct))
        {
            var found = await network.Nodes[1].FindPeerAsync(serverKey.PublicKey, Ct).WaitAsync(Timeout, Ct);
            Assert.Contains(found.SelectMany(r => r.Peers), p => p.PublicKey.Span.SequenceEqual(serverKey.PublicKey.Span));
        }

        await network.Nodes[0].UnannounceAsync(topic, peerKey, Ct).WaitAsync(Timeout, Ct);
        var after = await network.Nodes[1].LookupAsync(topic, Ct).WaitAsync(Timeout, Ct);
        Assert.DoesNotContain(after.SelectMany(r => r.Peers), p => p.PublicKey.Span.SequenceEqual(peerKey.PublicKey.Span));
    }

    [Fact]
    public async Task Immutable_and_mutable_values_round_trip()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 2);
        var value = Encoding.UTF8.GetBytes("immutable " + Guid.NewGuid());

        var hash = await network.Nodes[0].ImmutablePutAsync(value, Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(HyperDhtNode.Hash(value), hash);
        Assert.Equal(value, await network.Nodes[1].ImmutableGetAsync(hash, Ct).WaitAsync(Timeout, Ct));

        using var signer = HyperDhtKeyPair.Generate();
        await network.Nodes[0].MutablePutAsync(signer, Encoding.UTF8.GetBytes("v1"), 1, Ct).WaitAsync(Timeout, Ct);
        await network.Nodes[0].MutablePutAsync(signer, Encoding.UTF8.GetBytes("v2"), 2, Ct).WaitAsync(Timeout, Ct);
        var mutable = await network.Nodes[1].MutableGetAsync(signer.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        Assert.NotNull(mutable);
        Assert.Equal(2UL, mutable.Sequence);
        Assert.Equal("v2", Encoding.UTF8.GetString(mutable.Value.Span));
        Assert.Equal(64, mutable.Signature.Length);

        using var missing = HyperDhtKeyPair.Generate();
        Assert.Null(await network.Nodes[1].MutableGetAsync(missing.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct));
    }

    [Fact]
    public async Task Query_cancellation_reaches_the_native_query()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        using var seed = new SilentSeed();
        await using var node = await seed.CreateNodeAsync();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        cts.CancelAfter(TimeSpan.FromMilliseconds(300));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => node.LookupAsync(new byte[32], cts.Token).WaitAsync(Timeout, Ct));

        // The node stays usable after a cancelled query.
        var state = await node.GetStateAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.NotEqual(0, state.Port);
    }

    [Fact]
    public async Task Disposing_a_node_fails_pending_work_and_closes_streams()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 1);
        var serverNode = await network.AddNodeAsync();
        using var serverKey = HyperDhtKeyPair.Generate();
        var server = await serverNode.ListenAsync(serverKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        var accept = server.AcceptAsync(Ct).AsTask();
        await using var client = await network.Nodes[0].ConnectAsync(serverKey.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        var accepted = await accept.WaitAsync(Timeout, Ct);
        var pendingAccept = server.AcceptAsync(Ct).AsTask();

        using var seed = new SilentSeed();
        var silent = await seed.CreateNodeAsync();
        var pendingLookup = silent.LookupAsync(new byte[32], Ct);
        await silent.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pendingLookup.WaitAsync(Timeout, Ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => silent.GetStateAsync(Ct));

        await serverNode.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await accepted.Completion.WaitAsync(Timeout, Ct);
        await server.Completion.WaitAsync(Timeout, Ct);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pendingAccept.WaitAsync(Timeout, Ct));
        Assert.Equal(0, await client.ReadAsync(new byte[1], Ct).AsTask().WaitAsync(Timeout, Ct));
        await server.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await accepted.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
    }

    [Fact]
    public async Task Node_reports_state_and_raises_bootstrapped()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 0);
        var options = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
        options.BootstrapNodes.Add(network.BootstrapEndPoint);
        var raised = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var node = await HyperDhtNode.CreateAsync(options, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        node.Bootstrapped += (_, _) => raised.TrySetResult();

        await node.WaitForBootstrappedAsync(Ct).WaitAsync(Timeout, Ct);
        var state = await node.GetStateAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.True(state.IsBootstrapped);
        Assert.NotEqual(0, state.Port);
        Assert.Equal(32, node.DefaultPublicKey.Length);

        var bootstrapState = await network.Bootstrapper.GetStateAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(network.BootstrapEndPoint.Port, bootstrapState.Port);
        Assert.Equal(new HyperDhtNodeStatistics(0, 0, 0, 0, 0, 0), await node.GetStatisticsAsync(Ct).WaitAsync(Timeout, Ct));
    }

    [Fact]
    public async Task Bootstrapper_binds_a_separate_address_and_advertises_its_endpoint()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        var port = NativeTestEnvironment.FreeLoopbackPort();

        // 192.0.2.1 (TEST-NET-1) is not local: without the separate bind address the bind fails.
        var advertised = new IPEndPoint(IPAddress.Parse("192.0.2.1"), port);
        await using var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(advertised, bindAddress: IPAddress.Loopback, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        var bootstrapState = await bootstrapper.GetStateAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(port, bootstrapState.Port);
        Assert.Equal(advertised, bootstrapState.PublicEndPoint);

        var options = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
        options.BootstrapNodes.Add(new IPEndPoint(IPAddress.Loopback, port));
        await using var node = await HyperDhtNode.CreateAsync(options, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        await node.WaitForBootstrappedAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.True((await node.GetStateAsync(Ct).WaitAsync(Timeout, Ct)).IsBootstrapped);
    }

    private static async Task<byte[]> ReadExactlyAsync(Stream stream, int length)
    {
        var buffer = new byte[length];
        await stream.ReadExactlyAsync(buffer, Ct);
        return buffer;
    }
}

/// <summary>A bound loopback socket that never answers: queries seeded with it wait until timeout or cancellation.</summary>
internal sealed class SilentSeed : IDisposable
{
    private readonly Socket _socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

    public SilentSeed() => _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));

    public async Task<HyperDhtNode> CreateNodeAsync()
    {
        var options = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
        options.BootstrapNodes.Add((IPEndPoint)_socket.LocalEndPoint!);
        return await HyperDhtNode.CreateAsync(options, cancellationToken: NativeTestEnvironment.Ct)
            .WaitAsync(NativeTestEnvironment.Timeout, NativeTestEnvironment.Ct);
    }

    public void Dispose() => _socket.Dispose();
}