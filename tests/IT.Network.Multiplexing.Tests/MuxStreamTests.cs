using System.Security.Cryptography;
using static IT.Network.Multiplexing.Tests.MultiplexerTests;
using static IT.Network.Multiplexing.Tests.TestUtil;

namespace IT.Network.Multiplexing.Tests;

public sealed class MuxStreamTests
{
    [Fact]
    public async Task Large_streams_transfer_both_ways_with_flow_control()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("file");
        var options = new MuxStreamOptions { ReceiveWindowBytes = 64 * 1024 };
        var accept = MuxStream.AcceptAsync(listener, options, Utf8("ok"), Ct);
        await using var client = await MuxStream.OpenAsync(a, "file", Utf8("f1"), options, Utf8("hello"), Ct).WithTimeout();
        await using var server = await accept.WithTimeout();
        Assert.Equal("hello", Text(server.RemoteApplicationHandshake));
        Assert.Equal("ok", Text(client.RemoteApplicationHandshake));
        Assert.Equal(64 * 1024, client.SendWindowBytes);

        const int Size = 64 * 1024 * 1024;
        var up = Task.Run(() => SendAsync(client, Size, seed: 1), Ct);
        var down = Task.Run(() => SendAsync(server, Size, seed: 2), Ct);
        var receivedByServer = Task.Run(() => HashAsync(server), Ct);
        var receivedByClient = Task.Run(() => HashAsync(client), Ct);
        var sent = await Task.WhenAll(up, down).WaitAsync(TimeSpan.FromMinutes(3), Ct);
        Assert.Equal(sent[0], await receivedByServer.WaitAsync(TimeSpan.FromMinutes(3), Ct));
        Assert.Equal(sent[1], await receivedByClient.WaitAsync(TimeSpan.FromMinutes(3), Ct));
        await client.Channel.Completion.WithTimeout();
        await server.Channel.Completion.WithTimeout();
    }

    [Fact]
    public async Task A_slow_stream_reader_does_not_block_other_channels()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("bulk");
        var accept = MuxStream.AcceptAsync(listener, new MuxStreamOptions { ReceiveWindowBytes = 16 * 1024 }, cancellationToken: Ct);
        await using var writer = await MuxStream.OpenAsync(a, "bulk", cancellationToken: Ct).WithTimeout();
        await using var reader = await accept.WithTimeout();

        var write = writer.WriteAsync(new byte[1024 * 1024], Ct).AsTask();
        await Task.Delay(300, Ct);
        Assert.False(write.IsCompleted); // waiting for credit: nobody reads the stream

        var (x, y) = await OpenPairAsync(a, b, "chat");
        await x.SendAsync(0, Utf8("not blocked"), Ct);
        await ProtomuxInteropTests.AssertMessage(y, 0, Utf8("not blocked"));

        var buffer = new byte[1024 * 1024];
        var readTask = reader.ReadExactlyAsync(buffer, Ct).AsTask();
        await Task.WhenAll(write, readTask).WithTimeout();
    }

    [Fact]
    public async Task Close_without_end_is_reported_as_truncation_not_end_of_stream()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("s");
        var accept = MuxStream.AcceptAsync(listener, cancellationToken: Ct);
        await using var stream = await MuxStream.OpenAsync(a, "s", cancellationToken: Ct).WithTimeout();
        var server = await accept.WithTimeout();
        await server.WriteAsync(Utf8("partial"), Ct);
        server.Channel.Close();

        var buffer = new byte[7];
        await stream.ReadExactlyAsync(buffer, Ct).AsTask().WithTimeout();
        Assert.Equal("partial", Text(buffer));
        await Assert.ThrowsAsync<IOException>(() => stream.ReadAsync(buffer, Ct).AsTask().WithTimeout());
    }

    [Fact]
    public async Task Completing_writes_gives_end_of_stream_and_closes_the_channel()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("s");
        var accept = MuxStream.AcceptAsync(listener, cancellationToken: Ct);
        await using var client = await MuxStream.OpenAsync(a, "s", cancellationToken: Ct).WithTimeout();
        await using var server = await accept.WithTimeout();
        await client.WriteAsync(Utf8("done"), Ct);
        await client.CompleteWritesAsync(Ct);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.WriteAsync(Utf8("x"), Ct).AsTask());
        Assert.Equal("done", Text(await ReadToEndAsync(server)));
        await server.CompleteWritesAsync(Ct);
        Assert.Empty(await ReadToEndAsync(client));
        await client.Channel.Completion.WithTimeout();
        await server.Channel.Completion.WithTimeout();
    }

    [Fact]
    public async Task Abort_and_dispose_propagate_to_the_peer()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("s");
        var accept = MuxStream.AcceptAsync(listener, cancellationToken: Ct);
        await using var client = await MuxStream.OpenAsync(a, "s", cancellationToken: Ct).WithTimeout();
        await using var server = await accept.WithTimeout();
        server.Abort(300, "quota exceeded");
        var ex = await Assert.ThrowsAsync<MuxStreamAbortedException>(() => client.ReadAsync(new byte[1], Ct).AsTask().WithTimeout());
        Assert.Equal(300u, ex.Code);
        Assert.Equal("quota exceeded", ex.Reason);
        Assert.True(ex.Remote);
        await Assert.ThrowsAsync<MuxStreamAbortedException>(() => server.WriteAsync(new byte[1], Ct).AsTask());

        var accept2 = MuxStream.AcceptAsync(listener, cancellationToken: Ct);
        var client2 = await MuxStream.OpenAsync(a, "s", cancellationToken: Ct).WithTimeout();
        await using var server2 = await accept2.WithTimeout();
        await client2.DisposeAsync();
        ex = await Assert.ThrowsAsync<MuxStreamAbortedException>(() => server2.ReadAsync(new byte[1], Ct).AsTask().WithTimeout());
        Assert.Equal((uint)MuxStreamAbortCode.Canceled, ex.Code);
    }

    [Fact]
    public async Task A_peer_exceeding_its_credit_aborts_the_stream()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("s");
        var accept = MuxStream.AcceptAsync(listener, new MuxStreamOptions { ReceiveWindowBytes = 1000 }, cancellationToken: Ct);

        // A hand-written peer: handshake format 1, window 1000; then 1001 bytes of data without waiting for credit.
        var raw = await a.OpenChannelAsync("s", handshake: new byte[] { 1, 0xfd, 0xe8, 0x03 }, cancellationToken: Ct).WithTimeout();
        await using var stream = await accept.WithTimeout();
        await raw.SendAsync(0, new byte[600], Ct);
        await raw.SendAsync(0, new byte[401], Ct);

        var abort = await raw.ReceiveAsync(Ct).WithTimeout();
        Assert.Equal(3u, abort.Type);
        Assert.Equal((byte)MuxStreamAbortCode.ProtocolViolation, abort.Payload.Span[0]);
        var ex = await Assert.ThrowsAsync<MuxStreamAbortedException>(() => stream.ReadAsync(new byte[1], Ct).AsTask().WithTimeout());
        Assert.Equal((uint)MuxStreamAbortCode.ProtocolViolation, ex.Code);
        Assert.False(ex.Remote);
    }

    [Fact]
    public async Task Malformed_stream_handshakes_are_rejected_and_windows_are_bounded()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("s");
        var accept = MuxStream.AcceptAsync(listener, cancellationToken: Ct);
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => a.OpenChannelAsync("s", handshake: new byte[] { 2, 1 }, cancellationToken: Ct).WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, ex.Error);
        Assert.False(accept.IsCompleted);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            MuxStream.OpenAsync(a, "s", options: new MuxStreamOptions { ReceiveWindowBytes = a.Options.ChannelReceiveBufferBytes + 1 }, cancellationToken: Ct));
    }

    [Fact]
    public async Task A_canceled_write_aborts_instead_of_truncating_silently()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.Listen("s");
        var accept = MuxStream.AcceptAsync(listener, new MuxStreamOptions { ReceiveWindowBytes = 1024 }, cancellationToken: Ct);
        await using var client = await MuxStream.OpenAsync(a, "s", cancellationToken: Ct).WithTimeout();
        await using var server = await accept.WithTimeout();
        using var cts = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.WriteAsync(new byte[10_000], cts.Token).AsTask());
        // An abort discards data that was not read yet, like a TCP reset.
        var ex = await Assert.ThrowsAsync<MuxStreamAbortedException>(() => server.ReadExactlyAsync(new byte[2048], Ct).AsTask().WithTimeout());
        Assert.Equal((uint)MuxStreamAbortCode.Canceled, ex.Code);
    }

    private static async Task<byte[]> SendAsync(MuxStream stream, int size, int seed)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var random = new Random(seed);
        var chunk = new byte[100_000];
        for (var sent = 0; sent < size;)
        {
            var length = Math.Min(chunk.Length, size - sent);
            random.NextBytes(chunk.AsSpan(0, length));
            hash.AppendData(chunk, 0, length);
            await stream.WriteAsync(chunk.AsMemory(0, length), Ct);
            sent += length;
        }

        await stream.CompleteWritesAsync(Ct);
        return hash.GetHashAndReset();
    }

    private static async Task<byte[]> HashAsync(MuxStream stream)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[37_000];
        int read;
        while ((read = await stream.ReadAsync(buffer, Ct)) > 0)
        {
            hash.AppendData(buffer, 0, read);
        }

        return hash.GetHashAndReset();
    }

    private static async Task<byte[]> ReadToEndAsync(MuxStream stream)
    {
        using var memory = new MemoryStream();
        await stream.CopyToAsync(memory, Ct).WithTimeout();
        return memory.ToArray();
    }
}
