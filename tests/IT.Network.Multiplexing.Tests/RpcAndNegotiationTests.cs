using System.Text.Json.Serialization;
using static IT.Network.Multiplexing.Tests.MultiplexerTests;
using static IT.Network.Multiplexing.Tests.TestUtil;

namespace IT.Network.Multiplexing.Tests;

public sealed record AddRequest(int A, int B);

public sealed record AddResponse(int Sum);

[JsonSerializable(typeof(AddRequest))]
[JsonSerializable(typeof(AddResponse))]
internal sealed partial class TestJsonContext : JsonSerializerContext;

public sealed class RpcTests
{
    private static readonly IMessageSerializer<AddRequest> AddRequestJson = MessageSerializers.Json(TestJsonContext.Default.AddRequest);
    private static readonly IMessageSerializer<AddResponse> AddResponseJson = MessageSerializers.Json(TestJsonContext.Default.AddResponse);

    [Fact]
    public async Task Raw_typed_and_error_calls_round_trip()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        var (x, y) = await OpenPairAsync(a, b, "rpc");
        await using var client = new RpcChannel(x);
        await using var server = new RpcChannel(y);
        server.Register("echo", (payload, _) => ValueTask.FromResult(payload));
        server.Register("add", AddRequestJson, AddResponseJson, (r, _) => ValueTask.FromResult(new AddResponse(r.A + r.B)));
        server.Register("upper", MessageSerializers.Utf8, MessageSerializers.Utf8, (s, _) => ValueTask.FromResult(s.ToUpperInvariant()));
        server.Register("app-error", (_, _) => throw new RpcException(300, "quota exceeded"));
        server.Register("bug", (_, _) => throw new InvalidOperationException("secret detail"));
        client.Start();
        server.Start();

        Assert.Equal(Payload(5000), (await client.InvokeAsync("echo", Payload(5000), Ct).WithTimeout()).ToArray());
        Assert.Empty((await client.InvokeAsync("echo", ReadOnlyMemory<byte>.Empty, Ct).WithTimeout()).ToArray());
        Assert.Equal(new AddResponse(5), await client.InvokeAsync("add", new AddRequest(2, 3), AddRequestJson, AddResponseJson, Ct).WithTimeout());
        Assert.Equal("HI", await client.InvokeAsync("upper", "hi", MessageSerializers.Utf8, MessageSerializers.Utf8, Ct).WithTimeout());

        var ex = await Assert.ThrowsAsync<RpcException>(() => client.InvokeAsync("missing", Utf8("x"), Ct).WithTimeout());
        Assert.Equal((uint)RpcErrorCode.MethodNotFound, ex.Code);
        Assert.True(ex.Remote);
        ex = await Assert.ThrowsAsync<RpcException>(() => client.InvokeAsync("app-error", default, Ct).WithTimeout());
        Assert.Equal(300u, ex.Code);
        Assert.Equal("quota exceeded", ex.Message);
        ex = await Assert.ThrowsAsync<RpcException>(() => client.InvokeAsync("bug", default, Ct).WithTimeout());
        Assert.Equal((uint)RpcErrorCode.Internal, ex.Code);
        Assert.DoesNotContain("secret", ex.Message, StringComparison.Ordinal);
        ex = await Assert.ThrowsAsync<RpcException>(() => client.InvokeAsync("add", Utf8("{not json"), Ct).WithTimeout());
        Assert.Equal((uint)RpcErrorCode.InvalidRequest, ex.Code);

        // Concurrent calls are matched to their own responses.
        var results = await Task.WhenAll(Enumerable.Range(0, 200).Select(i =>
            client.InvokeAsync("add", new AddRequest(i, i), AddRequestJson, AddResponseJson, Ct))).WithTimeout();
        Assert.Equal(Enumerable.Range(0, 200).Select(i => new AddResponse(2 * i)), results);
    }

    [Fact]
    public async Task Handlers_beyond_the_limit_get_busy_and_cancellation_reaches_the_handler()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        var (x, y) = await OpenPairAsync(a, b, "rpc");
        await using var client = new RpcChannel(x);
        await using var server = new RpcChannel(y, new RpcOptions { MaxConcurrentHandlers = 1 });
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var observedCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.Register("wait", async (_, ct) =>
        {
            started.TrySetResult();
            try
            {
                await Task.Delay(System.Threading.Timeout.Infinite, ct);
            }
            catch (OperationCanceledException)
            {
                observedCancel.TrySetResult();
                throw;
            }

            return default;
        });
        client.Start();
        server.Start();

        using var cts = new CancellationTokenSource();
        var waiting = client.InvokeAsync("wait", default, cts.Token);
        await started.Task.WithTimeout();
        var busy = await Assert.ThrowsAsync<RpcException>(() => client.InvokeAsync("wait", default, Ct).WithTimeout());
        Assert.Equal((uint)RpcErrorCode.Busy, busy.Code);

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        await observedCancel.Task.WithTimeout();
    }

    [Fact]
    public async Task A_closed_channel_fails_pending_calls_without_replaying_them()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        var (x, y) = await OpenPairAsync(a, b, "rpc");
        await using var client = new RpcChannel(x);
        await using var server = new RpcChannel(y);
        var calls = 0;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.Register("slow", async (_, ct) =>
        {
            Interlocked.Increment(ref calls);
            started.TrySetResult();
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            return default;
        });
        client.Start();
        server.Start();

        var call = client.InvokeAsync("slow", default, Ct);
        await started.Task.WithTimeout();
        y.Close();
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => call.WithTimeout());
        Assert.Equal(MultiplexerError.ChannelClosed, ex.Error);
        ex = await Assert.ThrowsAsync<MultiplexerException>(() => client.InvokeAsync("slow", default, Ct).WithTimeout());
        Assert.Equal(MultiplexerError.ChannelClosed, ex.Error);
        Assert.Equal(1, Volatile.Read(ref calls));
    }

    [Theory]
    [InlineData("010161010161")] // request id 1 (method "a") twice while the first is running
    [InlineData("")] // an unknown message type
    public async Task Protocol_violations_close_the_rpc_channel(string requests)
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        var (raw, y) = await OpenPairAsync(a, b, "rpc");
        await using var server = new RpcChannel(y);
        server.Register("a", async (_, ct) =>
        {
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            return default;
        });
        server.Start();

        if (requests.Length == 0)
        {
            await raw.SendAsync(9, Utf8("?"), Ct);
        }
        else
        {
            var bytes = Convert.FromHexString(requests);
            await raw.SendAsync(0, bytes.AsMemory(0, 3), Ct);
            await raw.SendAsync(0, bytes.AsMemory(3), Ct);
        }

        await server.Completion.WithTimeout();
        Assert.Equal(ChannelCloseReason.Remote, await raw.Completion.WithTimeout());
    }

    [Fact]
    public async Task Calls_beyond_the_in_flight_limit_wait_for_a_slot()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        var (x, y) = await OpenPairAsync(a, b, "rpc");
        await using var client = new RpcChannel(x, new RpcOptions { MaxInFlightRequests = 1 });
        await using var server = new RpcChannel(y);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        server.Register("gate", async (_, _) =>
        {
            Interlocked.Increment(ref calls);
            await release.Task;
            return default;
        });
        client.Start();
        server.Start();

        var first = client.InvokeAsync("gate", default, Ct);
        var second = client.InvokeAsync("gate", default, Ct);
        await Task.Delay(300, Ct);
        Assert.Equal(1, Volatile.Read(ref calls));
        release.SetResult();
        await Task.WhenAll(first, second).WithTimeout();
        Assert.Equal(2, Volatile.Read(ref calls));
    }
}

public sealed class NegotiationTests
{
    [Fact]
    public async Task The_highest_common_version_and_shared_extensions_are_negotiated()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.ListenProtocol(new ProtocolDescriptor("chat", 2, 5, ["typing", "receipts"]));
        var accept = listener.AcceptAsync(Utf8("server"), Ct);
        await using var client = await a.OpenProtocolAsync(new ProtocolDescriptor("chat", 1, 3, ["receipts", "zz-extra"]), applicationHandshake: Utf8("client"), cancellationToken: Ct).WithTimeout();
        await using var server = await accept.WithTimeout();

        Assert.Equal(3u, client.Version);
        Assert.Equal(3u, server.Version);
        Assert.Equal(["receipts"], client.Extensions);
        Assert.Equal(["receipts"], server.Extensions);
        Assert.True(client.HasExtension("receipts"));
        Assert.False(server.HasExtension("typing"));
        Assert.Equal("server", Text(client.RemoteApplicationHandshake));
        Assert.Equal("client", Text(server.RemoteApplicationHandshake));
    }

    [Fact]
    public async Task Incompatible_and_malformed_peers_are_rejected_and_the_listener_continues()
    {
        var (a, b) = CreatePair();
        await using var _ = a;
        await using var __ = b;
        using var listener = b.ListenProtocol(new ProtocolDescriptor("chat", 4, 5));
        var accept = listener.AcceptAsync(cancellationToken: Ct);

        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => a.OpenProtocolAsync(new ProtocolDescriptor("chat", 1, 3), cancellationToken: Ct).WithTimeout());
        Assert.Equal(MultiplexerError.ChannelRejected, ex.Error);
        foreach (var hex in new[] { "", "02040501", "01050400", "010405", "0104050202616102616100", "0104050202626102616100", "010405010000", "0104ffffffffff0100000000" })
        {
            // Empty, unknown format, min > max, truncated, duplicate, unsorted and empty extensions, version > uint.MaxValue.
            ex = await Assert.ThrowsAsync<MultiplexerException>(() => a.OpenChannelAsync("chat", handshake: Convert.FromHexString(hex), cancellationToken: Ct).WithTimeout());
            Assert.Equal(MultiplexerError.ChannelRejected, ex.Error);
        }

        Assert.False(accept.IsCompleted);
        await using var client = await a.OpenProtocolAsync(new ProtocolDescriptor("chat", 5, 9), cancellationToken: Ct).WithTimeout();
        await using var server = await accept.WithTimeout();
        Assert.Equal(5u, client.Version);
        Assert.Equal(5u, server.Version);
    }

    [Fact]
    public void Descriptors_are_validated()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolDescriptor("p", 3, 2));
        Assert.Throws<ArgumentException>(() => new ProtocolDescriptor("p", 1, 1, [""]));
        Assert.Throws<ArgumentException>(() => new ProtocolDescriptor("p", 1, 1, [new string('x', 65)]));
        Assert.Throws<ArgumentException>(() => new ProtocolDescriptor("p", 1, 1, Enumerable.Range(0, 33).Select(i => $"e{i}")));
        Assert.Equal(["a", "b"], new ProtocolDescriptor("p", 1, 1, ["b", "a", "b"]).Extensions);
    }
}
