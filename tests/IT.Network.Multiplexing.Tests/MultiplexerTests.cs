using static IT.Network.Multiplexing.Tests.ProtomuxInteropTests;
using static IT.Network.Multiplexing.Tests.TestUtil;

namespace IT.Network.Multiplexing.Tests;

public sealed class MultiplexerTests
{
    [Fact]
    public async Task Channels_open_exchange_messages_and_close_both_ways()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("chat");

        var open = a.OpenChannelAsync("chat", Utf8("room"), Utf8("hi"), Ct);
        var request = await listener.AcceptRequestAsync(Ct).WithTimeout();
        Assert.Equal("room", Text(request.Id));
        Assert.Equal("hi", Text(request.RemoteHandshake));
        var server = request.Accept(Utf8("welcome"));
        var client = await open.WithTimeout();
        Assert.Equal("welcome", Text(client.RemoteHandshake));
        Assert.True(client.IsOpen && server.IsOpen);

        await client.SendAsync(7, Utf8("ping"), Ct);
        await AssertMessage(server, 7, Utf8("ping"));
        await server.SendAsync(8, Utf8("pong"), Ct);
        await AssertMessage(client, 8, Utf8("pong"));

        await server.SendAsync(1, Utf8("last"), Ct);
        server.Close();
        Assert.Equal(ChannelCloseReason.Remote, await client.Completion.WithTimeout());
        await AssertMessage(client, 1, Utf8("last"));
        var closed = await Assert.ThrowsAsync<MultiplexerException>(() => client.ReceiveAsync(Ct).AsTask());
        Assert.Equal(MultiplexerError.ChannelClosed, closed.Error);
        await Assert.ThrowsAsync<MultiplexerException>(() => client.SendAsync(0, Utf8("x"), Ct).AsTask());
        Assert.Equal(0, a.ChannelCount);
        Assert.Equal(0, b.ChannelCount);
    }

    [Fact]
    public async Task Simultaneous_opens_with_the_same_key_pair_without_a_listener()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        var ca = a.OpenChannelAsync("sync", Utf8("doc-1"), Utf8("a"), Ct);
        var cb = b.OpenChannelAsync("sync", Utf8("doc-1"), Utf8("b"), Ct);
        var (x, y) = (await ca.WithTimeout(), await cb.WithTimeout());
        Assert.Equal("b", Text(x.RemoteHandshake));
        Assert.Equal("a", Text(y.RemoteHandshake));
        await x.SendAsync(0, Utf8("1"), Ct);
        await AssertMessage(y, 0, Utf8("1"));
    }

    [Fact]
    public async Task Opens_without_a_listener_are_rejected_and_listener_disposal_rejects_pending_requests()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => a.OpenChannelAsync("none", cancellationToken: Ct).WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, ex.Error);

        var listener = b.Listen("later");
        using var barrier = b.Listen("barrier");
        var first = a.OpenChannelAsync("later", cancellationToken: Ct);
        var request = await listener.AcceptRequestAsync(Ct).WithTimeout();
        var second = a.OpenChannelAsync("later", cancellationToken: Ct);
        // Frames are processed in order: once the barrier channel opens, the second request is queued in the listener.
        var barrierOpen = a.OpenChannelAsync("barrier", cancellationToken: Ct);
        await barrier.AcceptAsync(cancellationToken: Ct).WithTimeout();
        await barrierOpen.WithTimeout();

        listener.Dispose();
        ex = await Assert.ThrowsAsync<MultiplexerException>(() => second.WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, ex.Error);
        // A request already handed to the application stays its responsibility.
        Assert.False(first.IsCompleted);
        request.Reject();
        ex = await Assert.ThrowsAsync<MultiplexerException>(() => first.WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, ex.Error);
        Assert.Equal(1, a.ChannelCount);
    }

    [Fact]
    public async Task Many_concurrent_channels_keep_per_channel_order()
    {
        var (a, b) = CreatePair(null, new MultiplexerOptions { MaxPendingIncomingChannels = 128 });
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("echo");
        const int Channels = 100;
        const int Messages = 50;
        var server = Task.Run(async () =>
        {
            var tasks = new List<Task>();
            for (var i = 0; i < Channels; i++)
            {
                var channel = await listener.AcceptAsync(cancellationToken: Ct);
                tasks.Add(Task.Run(async () =>
                {
                    await foreach (var message in channel.ReadAllAsync(Ct))
                    {
                        await channel.SendAsync(message.Type, message.Payload, Ct);
                    }
                }, Ct));
            }

            await Task.WhenAll(tasks);
        }, Ct);

        await Task.WhenAll(Enumerable.Range(0, Channels).Select(c => Task.Run(async () =>
        {
            var channel = await a.OpenChannelAsync("echo", Utf8($"c{c}"), cancellationToken: Ct);
            var send = Task.Run(async () =>
            {
                for (var m = 0; m < Messages; m++)
                {
                    await channel.SendAsync((uint)m, Utf8($"{c}/{m}"), Ct);
                }
            }, Ct);
            for (var m = 0; m < Messages; m++)
            {
                await AssertMessage(channel, (uint)m, Utf8($"{c}/{m}"));
            }

            await send;
            channel.Close();
        }, Ct))).WithTimeout();
        await server.WithTimeout();
    }

    [Fact]
    public async Task Message_size_is_bounded_by_the_frame_limit()
    {
        var options = new MultiplexerOptions { MaxFrameBytes = 4096 };
        var (a, b) = CreatePair(options, options);
        await using var _ = a;
        await using var __ = b;
        var (x, y) = await OpenPairAsync(a, b);

        var max = x.MaxPayloadBytes(0);
        await x.SendAsync(0, Payload(max), Ct);
        await AssertMessage(y, 0, Payload(max));
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => x.SendAsync(0, Payload(max + 1), Ct).AsTask());
        Assert.Equal(MultiplexerError.LimitExceeded, ex.Error);
        Assert.True(x.IsOpen);
    }

    [Fact]
    public async Task A_full_receive_queue_applies_backpressure_to_the_sender()
    {
        var receiver = new MultiplexerOptions { MaxFrameBytes = 4096, ChannelReceiveBufferMessages = 4, ChannelReceiveBufferBytes = 4096 };
        var sender = new MultiplexerOptions { MaxQueuedSendFrames = 4 };
        var (a, b) = CreatePair(sender, receiver);
        await using var _ = a;
        await using var __ = b;
        var (x, y) = await OpenPairAsync(a, b);

        const int Count = 400;
        var sending = Task.Run(async () =>
        {
            for (var i = 0; i < Count; i++)
            {
                await x.SendAsync(0, Payload(1024), Ct);
            }
        }, Ct);

        // 400 KiB cannot fit in the receive queue, the in-memory pipe and the send queue while nobody reads.
        await Task.Delay(500, Ct);
        Assert.False(sending.IsCompleted);

        for (var i = 0; i < Count; i++)
        {
            await AssertMessage(y, 0, Payload(1024));
        }

        await sending.WithTimeout();
    }

    [Fact]
    public async Task Cancellation_stops_waiting_operations_without_breaking_the_multiplexer()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("slow");

        using var cts = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => a.OpenChannelAsync("slow", cancellationToken: cts.Token));
        // The canceled open sent a close: the listener skips the request if the close arrived first. If the request was
        // already dequeued, accepting it yields a channel the peer has closed; it never becomes a usable channel.
        var next = a.OpenChannelAsync("slow", Utf8("next"), cancellationToken: Ct);
        var accepted = await listener.AcceptAsync(cancellationToken: Ct).WithTimeout();
        if (accepted.Id.Length == 0)
        {
            await accepted.Completion.WithTimeout();
            accepted = await listener.AcceptAsync(cancellationToken: Ct).WithTimeout();
        }

        Assert.Equal("next", Text(accepted.Id));
        await next.WithTimeout();
        accepted.Close();

        var (x, y) = await OpenPairAsync(a, b);
        using var receive = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => y.ReceiveAsync(receive.Token).AsTask());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => x.SendAsync(0, Utf8("x"), new CancellationToken(true)).AsTask());
        await x.SendAsync(0, Utf8("still works"), Ct);
        await AssertMessage(y, 0, Utf8("still works"));
    }

    [Fact]
    public async Task Remote_channel_limit_rejects_further_opens()
    {
        var (a, b) = CreatePair(null, new MultiplexerOptions { MaxRemoteChannels = 2 });
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("p");
        var accepting = Task.Run(async () =>
        {
            while (true)
            {
                await listener.AcceptAsync(cancellationToken: Ct);
            }
        }, Ct);
        await a.OpenChannelAsync("p", cancellationToken: Ct).WithTimeout();
        await a.OpenChannelAsync("p", cancellationToken: Ct).WithTimeout();
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => a.OpenChannelAsync("p", cancellationToken: Ct).WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, ex.Error);
    }

    [Fact]
    public async Task Disposal_closes_every_channel_on_both_sides()
    {
        var (a, b) = CreatePair();
        var (x, y) = await OpenPairAsync(a, b);
        await a.DisposeAsync();
        Assert.Equal(ChannelCloseReason.MultiplexerClosed, await x.Completion.WithTimeout());
        await a.Completion.WithTimeout();
        Assert.Equal(ChannelCloseReason.MultiplexerClosed, await y.Completion.WithTimeout());
        await b.Completion.WithTimeout();
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => a.OpenChannelAsync("p", cancellationToken: Ct));
        Assert.Equal(MultiplexerError.MultiplexerClosed, ex.Error);
        await b.DisposeAsync();
    }

    [Theory]
    [InlineData("0001", MultiplexerError.ProtocolViolation)] // truncated open
    [InlineData("00010001610000", MultiplexerError.ProtocolViolation)] // open with channel id 0
    [InlineData("000102016100", MultiplexerError.ProtocolViolation)] // open skipping an id
    [InlineData("0001fd0100016100", MultiplexerError.ProtocolViolation)] // non-canonical uint (1 in 3 bytes)
    [InlineData("000000020000", MultiplexerError.ProtocolViolation)] // nested batch
    [InlineData("00000105000161", MultiplexerError.ProtocolViolation)] // truncated batch entry
    [InlineData("000207", MultiplexerError.ProtocolViolation)] // reject of an unknown channel
    [InlineData("00010102c32800", MultiplexerError.ProtocolViolation)] // invalid UTF-8 protocol name
    public async Task Malformed_frames_fail_the_multiplexer(string hex, MultiplexerError error)
    {

        var (local, remote) = DuplexStream.CreatePair();
        var mux = new Multiplexer(local, null, null, ownsStream: true);
        await using var _ = mux;
        mux.Start();
        await using var peer = new RawPeer(remote);
        await peer.WriteFrameAsync(hex);
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => mux.Completion.WithTimeout());
        Assert.Equal(error, ex.Error);
    }

    [Fact]
    public async Task Oversized_frames_and_truncated_sessions_fail_the_multiplexer()
    {
        var (local, remote) = DuplexStream.CreatePair();
        var mux = new Multiplexer(local, new MultiplexerOptions { MaxFrameBytes = 1024 }, null, ownsStream: true);
        await using var _ = mux;
        mux.Start();
        await remote.WriteAsync(new byte[] { 0x01, 0x04, 0x00 }, Ct); // 1025 bytes
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => mux.Completion.WithTimeout());
        Assert.Equal(MultiplexerError.LimitExceeded, ex.Error);

        (local, remote) = DuplexStream.CreatePair();
        var truncated = new Multiplexer(local, null, null, ownsStream: true);
        await using var __ = truncated;
        truncated.Start();
        await remote.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x00 }, Ct);
        await remote.DisposeAsync();
        ex = await Assert.ThrowsAsync<MultiplexerException>(() => truncated.Completion.WithTimeout());
        Assert.Equal(MultiplexerError.ProtocolViolation, ex.Error);
    }

    [Fact]
    public async Task Unknown_channels_types_and_control_messages_are_ignored_like_protomux()
    {
        var (local, remote) = DuplexStream.CreatePair();
        var mux = new Multiplexer(local, null, null, ownsStream: true);
        await using var _ = mux;
        using var listener = mux.Listen("p");
        mux.Start();
        await using var peer = new RawPeer(remote);
        await peer.WriteFrameAsync("090061"); // message for a channel that does not exist
        await peer.WriteFrameAsync("0009"); // unknown control type
        await peer.WriteFrameAsync("000305"); // close of an unknown channel
        await peer.WriteFrameAsync("00010101700000"); // open channel 1 "p" with empty id and a 0x00 handshake byte
        var channel = await listener.AcceptAsync(cancellationToken: Ct).WithTimeout();
        Assert.Equal("0001010170", (await peer.ReadFrameHexAsync())[..10]);
        await peer.WriteFrameAsync("0105616263"); // type 5 on channel 1
        await AssertMessage(channel, 5, Utf8("abc"));
        Assert.False(mux.Completion.IsCompleted);
    }

    [Fact]
    public async Task A_peer_that_closes_a_pending_open_gets_a_reject()
    {
        var (local, remote) = DuplexStream.CreatePair();
        var mux = new Multiplexer(local, null, null, ownsStream: true);
        await using var _ = mux;
        using var listener = mux.Listen("p");
        mux.Start();
        await using var peer = new RawPeer(remote);
        await peer.WriteFrameAsync("000101017000");
        var request = await listener.AcceptRequestAsync(Ct).WithTimeout();
        await peer.WriteFrameAsync("000301");
        Assert.Equal("000201", await peer.ReadFrameHexAsync());
        var ex = Assert.Throws<MultiplexerException>(() => request.Accept());
        Assert.Equal(MultiplexerError.ChannelClosed, ex.Error);
    }

    [Fact]
    public void Options_are_validated()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => CreatePair(new MultiplexerOptions { MaxFrameBytes = 0x1000000 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => CreatePair(new MultiplexerOptions { MaxChannels = 0 }));
    }

    internal static async Task<(MuxChannel A, MuxChannel B)> OpenPairAsync(Multiplexer a, Multiplexer b, string protocol = "pair")
    {
        using var listener = b.Listen(protocol);
        var open = a.OpenChannelAsync(protocol, cancellationToken: Ct);
        var accepted = await listener.AcceptAsync(cancellationToken: Ct).WithTimeout();
        return (await open.WithTimeout(), accepted);
    }
}
