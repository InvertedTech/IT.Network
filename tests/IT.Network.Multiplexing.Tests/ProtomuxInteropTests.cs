using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using static IT.Network.Multiplexing.Tests.TestUtil;

namespace IT.Network.Multiplexing.Tests;

/// <summary>Protomux 3.13.1 wire compatibility: committed fixtures captured from the pinned JS package, and a live JS peer.</summary>
public sealed class ProtomuxInteropTests
{
    private static readonly JsonElement Fixtures = LoadFixtures();

    [Fact]
    public void Compact_encoding_matches_the_pinned_vectors()
    {
        Assert.Equal("3.13.1", Fixtures.GetProperty("protomux").GetString());
        Assert.Equal("3.7.1", Fixtures.GetProperty("compactEncoding").GetString());
        foreach (var vector in Fixtures.GetProperty("uints").EnumerateArray())
        {
            var value = ulong.Parse(vector.GetProperty("value").GetString()!, System.Globalization.CultureInfo.InvariantCulture);
            var expected = Convert.FromHexString(vector.GetProperty("hex").GetString()!);
            var buffer = new byte[CompactEncoding.UintLength(value)];
            CompactEncoding.WriteUint(buffer, value);
            Assert.Equal(expected, buffer);
            var reader = new CompactEncoding.Reader(expected);
            Assert.Equal(value, reader.ReadUint());
            Assert.True(reader.End);
        }

        foreach (var vector in Fixtures.GetProperty("strings").EnumerateArray())
        {
            var value = vector.GetProperty("value").GetString()!;
            var expected = Convert.FromHexString(vector.GetProperty("hex").GetString()!);
            var buffer = new byte[CompactEncoding.StringLength(value)];
            CompactEncoding.WriteString(buffer, value);
            Assert.Equal(expected, buffer);
            Assert.Equal(value, new CompactEncoding.Reader(expected).ReadString(1024));
        }
    }

    [Theory]
    [InlineData("fd0100")] // 1 encoded in 3 bytes
    [InlineData("fe00010000")] // 256 encoded in 5 bytes

    [InlineData("ff0000000000002000")] // 2^53
    [InlineData("fd01")] // truncated
    [InlineData("")]
    public void Compact_encoding_rejects_non_canonical_out_of_range_and_truncated_integers(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var ex = Assert.Throws<MultiplexerException>(() => new CompactEncoding.Reader(bytes).ReadUint());
        Assert.Equal(MultiplexerError.ProtocolViolation, ex.Error);
    }

    [Fact]
    public void Compact_encoding_rejects_invalid_utf8_and_oversized_strings()
    {
        Assert.Throws<MultiplexerException>(() => new CompactEncoding.Reader(Convert.FromHexString("02c328")).ReadString(16));
        Assert.Throws<MultiplexerException>(() => new CompactEncoding.Reader(Convert.FromHexString("03616263")).ReadString(2));
        Assert.Throws<MultiplexerException>(() => new CompactEncoding.Reader(Convert.FromHexString("0561")).ReadString(16));
    }

    [Fact]
    public async Task Fixtures_match_the_pinned_js_oracle()
    {
        ProtomuxOracle.RequireOrSkip();
        await using var oracle = ProtomuxOracle.Start("fixtures");
        var live = await oracle.WaitForAsync("fixtures");
        Assert.Equal(Fixtures.GetRawText(), live.GetRawText());
    }

    [Fact]
    public async Task Opener_side_frames_are_byte_identical_to_protomux()
    {
        var (local, remote) = DuplexStream.CreatePair();
        await using var mux = new Multiplexer(local, null, null, ownsStream: true);
        mux.Start();
        await using var peer = new RawPeer(remote);

        var open = mux.OpenChannelAsync("itnet/fixture", Utf8("abcd"), Utf8("hello"), Ct);
        Assert.Equal(Frame("open-with-id-and-handshake", "a", 0), await peer.ReadFrameHexAsync());
        await peer.WriteFrameAsync(Frame("open-with-id-and-handshake", "b", 0));
        var channel = await open.WithTimeout();
        Assert.Equal("world", Text(channel.RemoteHandshake));
        Assert.Equal("abcd", Text(channel.Id));

        await channel.SendAsync(0, Utf8("ping"), Ct);
        Assert.Equal(Frame("messages", "a", 0), await peer.ReadFrameHexAsync());
        await channel.SendAsync(1, Payload(300), Ct);
        Assert.Equal(Frame("messages", "a", 1), await peer.ReadFrameHexAsync());
        await peer.WriteFrameAsync(Frame("messages", "b", 0));
        var message = await channel.ReceiveAsync(Ct).WithTimeout();
        Assert.Equal(0u, message.Type);
        Assert.True(message.Payload.IsEmpty);

        var openPlain = mux.OpenChannelAsync("itnet/plain", cancellationToken: Ct);
        Assert.Equal(Frame("open-without-id-or-handshake", "a", 0), await peer.ReadFrameHexAsync());
        await peer.WriteFrameAsync(Frame("open-without-id-or-handshake", "b", 0));
        var plain = await openPlain.WithTimeout();
        Assert.True(plain.Id.IsEmpty);

        var openRejected = mux.OpenChannelAsync("itnet/unknown", cancellationToken: Ct);
        Assert.Equal(Frame("reject", "a", 0), await peer.ReadFrameHexAsync());
        await peer.WriteFrameAsync(Frame("reject", "b", 0));
        var rejected = await Assert.ThrowsAsync<MultiplexerException>(() => openRejected.WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, rejected.Error);

        channel.Close();
        Assert.Equal(Frame("close", "a", 0), await peer.ReadFrameHexAsync());
        plain.Close();
        Assert.Equal(Frame("close-second", "a", 0), await peer.ReadFrameHexAsync());
        Assert.Equal(ChannelCloseReason.Local, await channel.Completion.WithTimeout());
    }

    [Fact]
    public async Task Responder_side_frames_are_byte_identical_and_batches_decode()
    {
        var (local, remote) = DuplexStream.CreatePair();
        await using var mux = new Multiplexer(local, null, null, ownsStream: true);
        using var fixtureListener = mux.Listen("itnet/fixture");
        using var plainListener = mux.Listen("itnet/plain");
        mux.Start();
        await using var peer = new RawPeer(remote);

        await peer.WriteFrameAsync(Frame("open-with-id-and-handshake", "a", 0));
        var request = await fixtureListener.AcceptRequestAsync(Ct).WithTimeout();
        Assert.Equal("abcd", Text(request.Id));
        Assert.Equal("hello", Text(request.RemoteHandshake));
        var channel = request.Accept(Utf8("world"));
        Assert.Equal(Frame("open-with-id-and-handshake", "b", 0), await peer.ReadFrameHexAsync());

        await peer.WriteFrameAsync(Frame("messages", "a", 0));
        await peer.WriteFrameAsync(Frame("messages", "a", 1));
        await AssertMessage(channel, 0, Utf8("ping"));
        await AssertMessage(channel, 1, Payload(300));
        await channel.SendAsync(0, ReadOnlyMemory<byte>.Empty, Ct);
        Assert.Equal(Frame("messages", "b", 0), await peer.ReadFrameHexAsync());

        await peer.WriteFrameAsync(Frame("corked-batch", "a", 0));
        await AssertMessage(channel, 0, Utf8("one"));
        await AssertMessage(channel, 1, Utf8("two"));
        await AssertMessage(channel, 0, Utf8("three"));

        await peer.WriteFrameAsync(Frame("open-without-id-or-handshake", "a", 0));
        var plain = await plainListener.AcceptAsync(cancellationToken: Ct).WithTimeout();
        Assert.Equal(Frame("open-without-id-or-handshake", "b", 0), await peer.ReadFrameHexAsync());

        await peer.WriteFrameAsync(Frame("reject", "a", 0));
        Assert.Equal(Frame("reject", "b", 0), await peer.ReadFrameHexAsync());

        await peer.WriteFrameAsync(Frame("close", "a", 0));
        Assert.Equal(ChannelCloseReason.Remote, await channel.Completion.WithTimeout());
        await peer.WriteFrameAsync(Frame("close-second", "a", 0));
        Assert.Equal(ChannelCloseReason.Remote, await plain.Completion.WithTimeout());
        Assert.Equal(0, mux.ChannelCount);
    }

    [Fact]
    public async Task Interoperates_with_a_live_js_protomux_peer()
    {
        ProtomuxOracle.RequireOrSkip();
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        await using var oracle = ProtomuxOracle.Start("peer", ((IPEndPoint)tcp.LocalEndpoint).Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        using var socket = await tcp.AcceptSocketAsync(Ct).AsTask().WithTimeout();
        socket.NoDelay = true;
        var mux = new Multiplexer(new NetworkStream(socket, ownsSocket: true), null, null, ownsStream: true);
        await using var _ = mux;
        using var jsListener = mux.Listen("itnet/js");
        mux.Start();
        Assert.Equal("3.13.1", (await oracle.WaitForAsync("ready")).GetProperty("protomux").GetString());

        // JS opens a channel with an id and handshake, then sends a corked batch and a large message.
        var request = await jsListener.AcceptRequestAsync(Ct).WithTimeout();
        Assert.Equal("abcd", Text(request.Id));
        Assert.Equal("from-js", Text(request.RemoteHandshake));
        var js = request.Accept(Utf8("from-dotnet"));
        var jsOpen = await oracle.WaitForAsync("open", e => e.GetProperty("protocol").GetString() == "itnet/js");
        Assert.Equal(Convert.ToHexStringLower(Utf8("from-dotnet")), jsOpen.GetProperty("handshake").GetString());
        await AssertMessage(js, 0, Utf8("one"));
        await AssertMessage(js, 0, Utf8("two"));
        await AssertMessage(js, 0, Utf8("three"));
        await AssertMessage(js, 1, Payload(60000));

        // .NET opens; JS pairs and echoes.
        var echo = await mux.OpenChannelAsync("itnet/echo", handshake: Utf8("x"), cancellationToken: Ct).WithTimeout();
        Assert.Equal("echo-ready", Text(echo.RemoteHandshake));
        await echo.SendAsync(0, Utf8("hello"), Ct);
        await AssertMessage(echo, 1, Utf8("hello"));
        await echo.SendAsync(0, Payload(60000), Ct);
        await AssertMessage(echo, 1, Payload(60000));

        // Concurrent channels with the same key pair FIFO; each echoes its own ordered messages.
        var channels = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => mux.OpenChannelAsync("itnet/echo", cancellationToken: Ct))).WithTimeout();
        await Task.WhenAll(channels.Select((channel, index) => Task.Run(async () =>
        {
            for (var i = 0; i < 20; i++)
            {
                await channel.SendAsync(0, Utf8($"{index}:{i}"), Ct);
            }

            for (var i = 0; i < 20; i++)
            {
                await AssertMessage(channel, 1, Utf8($"{index}:{i}"));
            }
        }, Ct))).WithTimeout();

        // Unpaired protocols are rejected by JS; a type-2 message makes JS close its side.
        var rejected = await Assert.ThrowsAsync<MultiplexerException>(() => mux.OpenChannelAsync("itnet/nope", cancellationToken: Ct).WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, rejected.Error);
        await echo.SendAsync(2, ReadOnlyMemory<byte>.Empty, Ct);
        Assert.Equal(ChannelCloseReason.Remote, await echo.Completion.WithTimeout());

        // .NET closes a channel; JS sees a remote close.
        js.Close();
        var jsClose = await oracle.WaitForAsync("close", e => e.GetProperty("protocol").GetString() == "itnet/js");
        Assert.True(jsClose.GetProperty("remote").GetBoolean());

        await mux.DisposeAsync();
        await oracle.WaitForAsync("closed");
    }

    internal static async Task AssertMessage(MuxChannel channel, uint type, byte[] payload)
    {
        var message = await channel.ReceiveAsync(Ct).WithTimeout();
        Assert.Equal(type, message.Type);
        Assert.Equal(payload, message.Payload.ToArray());
    }

    private static string Frame(string scenario, string from, int index) =>
        Fixtures.GetProperty("scenarios").EnumerateArray()
            .Single(s => s.GetProperty("name").GetString() == scenario)
            .GetProperty("frames").EnumerateArray()
            .Where(f => f.GetProperty("from").GetString() == from)
            .ElementAt(index)
            .GetProperty("hex").GetString()!;

    private static JsonElement LoadFixtures()
    {
        var text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "protomux-3.13.1.json"));
        using var document = JsonDocument.Parse(text);
        return document.RootElement.Clone();
    }
}
