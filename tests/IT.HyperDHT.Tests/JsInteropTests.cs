using System.Security.Cryptography;
using System.Text.Json;

namespace IT.HyperDHT.Tests;

/// <summary>
/// Wire interoperability with the pinned JS hyperdht releases, in both directions, over an isolated loopback testnet whose
/// bootstrapper is a C# node. Requires the native library and the JS oracle (<c>tests/interop</c>).
/// </summary>
public sealed class JsInteropTests
{
    private static readonly TimeSpan Timeout = NativeTestEnvironment.Timeout;

    private static CancellationToken Ct => NativeTestEnvironment.Ct;

    [Theory]
    [InlineData("6.29.1")]
    [InlineData("6.37.0")]
    public async Task CSharp_client_connects_to_JS_server(string version)
    {
        RequireAll(version);
        await using var network = await TestNetwork.CreateAsync(nodes: 1);
        var seed = RandomNumberGenerator.GetBytes(HyperDhtKeyPair.SeedLength);
        using var expectedKey = HyperDhtKeyPair.FromSeed(seed);

        await using var js = JsOracle.Start(version, network.BootstrapEndPoint, "server", Convert.ToHexStringLower(seed));
        Assert.Equal(version, (await js.WaitForAsync("ready")).GetProperty("version").GetString());
        var listening = await js.WaitForAsync("listening");
        Assert.Equal(Convert.ToHexStringLower(expectedKey.PublicKey.Span), listening.GetProperty("publicKey").GetString());

        var payload = Payload((1024 * 1024) + 17);
        await using (var client = await network.Nodes[0].ConnectAsync(expectedKey.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct))
        {
            Assert.Equal(expectedKey.PublicKey.ToArray(), client.RemotePublicKey.ToArray());
            var send = Task.Run(async () => await client.WriteAsync(payload, Ct), Ct);
            var echo = await ReadExactlyAsync(client, payload.Length).WaitAsync(Timeout, Ct);
            await send.WaitAsync(Timeout, Ct);
            Assert.True(payload.AsSpan().SequenceEqual(echo));

            await client.CloseAsync(Ct).WaitAsync(Timeout, Ct);

            var ended = await js.WaitForAsync("connection-ended");
            Assert.Equal(payload.Length, ended.GetProperty("length").GetInt32());
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(payload)), ended.GetProperty("sha256").GetString());
            Assert.Equal(Convert.ToHexStringLower(network.Nodes[0].DefaultPublicKey.Span), ended.GetProperty("remotePublicKey").GetString());
            Assert.Equal(Convert.ToHexStringLower(client.HandshakeHash.Span), ended.GetProperty("handshakeHash").GetString());
        }
    }

    [Theory]
    [InlineData("6.29.1")]
    [InlineData("6.37.0")]
    public async Task JS_client_connects_to_CSharp_server(string version)
    {
        RequireAll(version);
        await using var network = await TestNetwork.CreateAsync(nodes: 1);
        using var serverKey = HyperDhtKeyPair.Generate();
        await using var server = await network.Nodes[0].ListenAsync(serverKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        var accept = server.AcceptAsync(Ct).AsTask();

        const int length = (1024 * 1024) + 17;
        await using var js = JsOracle.Start(version, network.BootstrapEndPoint, "client", Convert.ToHexStringLower(serverKey.PublicKey.Span), length.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var ready = await js.WaitForAsync("ready");
        Assert.Equal(version, ready.GetProperty("version").GetString());

        await using var accepted = await accept.WaitAsync(Timeout, Ct);
        Assert.Equal(ready.GetProperty("publicKey").GetString(), Convert.ToHexStringLower(accepted.RemotePublicKey.Span));

        // Echo until the JS client ends, hashing what arrived.
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var received = 0;
        var buffer = new byte[64 * 1024];
        int read;
        while ((read = await accepted.ReadAsync(buffer, Ct).AsTask().WaitAsync(Timeout, Ct)) > 0)
        {
            hash.AppendData(buffer, 0, read);
            received += read;
            await accepted.WriteAsync(buffer.AsMemory(0, read), Ct).AsTask().WaitAsync(Timeout, Ct);
        }

        await accepted.CloseAsync(Ct).WaitAsync(Timeout, Ct);

        var connected = await js.WaitForAsync("connected");
        Assert.Equal(Convert.ToHexStringLower(serverKey.PublicKey.Span), connected.GetProperty("remotePublicKey").GetString());
        Assert.Equal(Convert.ToHexStringLower(accepted.HandshakeHash.Span), connected.GetProperty("handshakeHash").GetString());

        var result = await js.WaitForAsync("result");
        Assert.True(result.GetProperty("echoed").GetBoolean());
        Assert.Equal(length, result.GetProperty("length").GetInt32());
        Assert.Equal(length, received);
        Assert.Equal(result.GetProperty("sha256").GetString(), Convert.ToHexStringLower(hash.GetHashAndReset()));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(Payload(length))), result.GetProperty("sha256").GetString());
    }

    [Theory]
    [InlineData("6.29.1")]
    [InlineData("6.37.0")]
    public async Task Records_and_announcements_interoperate(string version)
    {
        RequireAll(version);
        await using var network = await TestNetwork.CreateAsync(nodes: 1);
        var node = network.Nodes[0];

        // C# immutable put, JS immutable get.
        var immutable = RandomNumberGenerator.GetBytes(100);
        var hash = await node.ImmutablePutAsync(immutable, Ct).WaitAsync(Timeout, Ct);
        var got = await RunAsync(version, network, "immutable-get", Convert.ToHexStringLower(hash));
        Assert.Equal(Convert.ToHexStringLower(immutable), got.GetProperty("value").GetString());

        // JS mutable put (signed by JS), C# mutable get (signature verified natively).
        var seed = RandomNumberGenerator.GetBytes(HyperDhtKeyPair.SeedLength);
        using var mutableKey = HyperDhtKeyPair.FromSeed(seed);
        var mutable = RandomNumberGenerator.GetBytes(80);
        var put = await RunAsync(version, network, "mutable-put", Convert.ToHexStringLower(seed), Convert.ToHexStringLower(mutable), "3");
        Assert.Equal(Convert.ToHexStringLower(mutableKey.PublicKey.Span), put.GetProperty("publicKey").GetString());
        var value = await node.MutableGetAsync(mutableKey.PublicKey, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        Assert.NotNull(value);
        Assert.Equal(3UL, value.Sequence);
        Assert.Equal(mutable, value.Value.ToArray());

        // JS announce, C# lookup.
        var jsTopic = RandomNumberGenerator.GetBytes(32);
        var jsSeed = RandomNumberGenerator.GetBytes(HyperDhtKeyPair.SeedLength);
        var announced = await RunAsync(version, network, "announce", Convert.ToHexStringLower(jsTopic), Convert.ToHexStringLower(jsSeed));
        var replies = await node.LookupAsync(jsTopic, Ct).WaitAsync(Timeout, Ct);
        Assert.Contains(
            replies.SelectMany(r => r.Peers),
            p => Convert.ToHexStringLower(p.PublicKey.Span) == announced.GetProperty("publicKey").GetString());

        // C# announce, JS lookup.
        var csTopic = RandomNumberGenerator.GetBytes(32);
        using var announcer = HyperDhtKeyPair.Generate();
        await node.AnnounceAsync(csTopic, announcer, Ct).WaitAsync(Timeout, Ct);
        var lookup = await RunAsync(version, network, "lookup", Convert.ToHexStringLower(csTopic));
        Assert.Contains(Convert.ToHexStringLower(announcer.PublicKey.Span), lookup.GetProperty("peers").EnumerateArray().Select(e => e.GetString()));
    }

    private static void RequireAll(string version)
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        JsOracle.RequireOrSkip(version);
    }

    private static async Task<JsonElement> RunAsync(string version, TestNetwork network, params string[] command)
    {
        await using var js = JsOracle.Start(version, network.BootstrapEndPoint, command);
        Assert.Equal(version, (await js.WaitForAsync("ready")).GetProperty("version").GetString());
        return await js.WaitForAsync("result");
    }

    /// <summary>The same deterministic pattern as <c>payload()</c> in oracle.js.</summary>
    private static byte[] Payload(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)((i * 31) + 7);
        }

        return data;
    }

    private static async Task<byte[]> ReadExactlyAsync(Stream stream, int length)
    {
        var buffer = new byte[length];
        await stream.ReadExactlyAsync(buffer, Ct);
        return buffer;
    }
}
