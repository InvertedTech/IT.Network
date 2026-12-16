using System.Security.Cryptography;

namespace IT.HyperDHT.Tests;

public sealed class RelayTests
{
    private static readonly TimeSpan Timeout = NativeTestEnvironment.Timeout;

    private static CancellationToken Ct => NativeTestEnvironment.Ct;

    [Fact]
    public async Task Peers_without_a_direct_path_transfer_through_the_relay()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 3);
        using var relayKey = HyperDhtKeyPair.Generate();
        using var serverKey = HyperDhtKeyPair.Generate();
        await using var relay = await network.Nodes[0].StartRelayAsync(relayKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(relayKey.PublicKey.ToArray(), relay.PublicKey.ToArray());

        // Holepunching disabled and fast-open/local paths off leave the relay as the only route on loopback.
        var serverOptions = new HyperDhtServerOptions { Holepunch = false, RelayThrough = relayKey.PublicKey.ToArray() };
        await using var server = await network.Nodes[1].ListenAsync(serverKey, serverOptions, Ct).WaitAsync(Timeout, Ct);
        var connectOptions = new HyperDhtConnectOptions
        {
            RelayThrough = relayKey.PublicKey.ToArray(),
            FastOpen = false,
            LocalConnection = false,
        };

        var accept = server.AcceptAsync(Ct).AsTask();
        await using var client = await network.Nodes[2].ConnectAsync(serverKey.PublicKey, connectOptions, Ct).WaitAsync(Timeout, Ct);
        await using var accepted = await accept.WaitAsync(Timeout, Ct);
        Assert.Equal(HyperDhtStreamPath.Relayed, await client.GetPathAsync(Ct));
        Assert.Equal(HyperDhtStreamPath.Relayed, await accepted.GetPathAsync(Ct));

        var payload = RandomNumberGenerator.GetBytes((256 * 1024) + 7);
        var send = Task.Run(async () =>
        {
            await client.WriteAsync(payload, Ct);
            await client.FlushAsync(Ct);
        }, Ct);
        var received = await ReadExactlyAsync(accepted, payload.Length).WaitAsync(Timeout, Ct);
        await send.WaitAsync(Timeout, Ct);
        Assert.True(payload.AsSpan().SequenceEqual(received));

        var clientStats = await network.Nodes[2].GetStatisticsAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(1, clientStats.RelaySuccesses);
        var stats = await relay.GetStatisticsAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(1, stats.PairsTotal);
        Assert.Equal(1, stats.ActivePairs);
        Assert.True(stats.BytesRelayed >= payload.Length, $"relayed {stats.BytesRelayed} bytes");
        Assert.False(stats.Saturated);

        // Closing the relay with a live pair must complete promptly and reject later use.
        await relay.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await relay.Completion.WaitAsync(Timeout, Ct);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => relay.GetStatisticsAsync(Ct));
    }

    [Fact]
    public async Task Relay_closes_with_its_node()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 0);
        var node = await network.AddNodeAsync();
        using var relayKey = HyperDhtKeyPair.Generate();
        var relay = await node.StartRelayAsync(relayKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);

        await node.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await relay.Completion.WaitAsync(Timeout, Ct);
        await relay.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
    }

    [Fact]
    public async Task Invalid_relay_options_are_rejected_before_any_native_call()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var network = await TestNetwork.CreateAsync(nodes: 1);
        var node = network.Nodes[0];
        using var key = HyperDhtKeyPair.Generate();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            node.StartRelayAsync(key, new HyperDhtRelayOptions { MaxPairs = 0 }, Ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            node.StartRelayAsync(key, new HyperDhtRelayOptions { MaxPairBytesPerSecond = 0 }, Ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            node.StartRelayAsync(key, new HyperDhtRelayOptions { IdleTimeout = TimeSpan.Zero }, Ct));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            node.ConnectAsync(key.PublicKey, new HyperDhtConnectOptions { RelayThrough = new byte[31] }, Ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            node.ConnectAsync(key.PublicKey, new HyperDhtConnectOptions { RelayThrough = new byte[32], RelayKeepAlive = TimeSpan.Zero }, Ct));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            node.ListenAsync(key, new HyperDhtServerOptions { RelayThrough = new byte[33] }, Ct));
    }

    private static async Task<byte[]> ReadExactlyAsync(Stream stream, int length)
    {
        var buffer = new byte[length];
        await stream.ReadExactlyAsync(buffer, Ct);
        return buffer;
    }
}
