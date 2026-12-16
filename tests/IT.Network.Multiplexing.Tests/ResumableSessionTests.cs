using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using IT.Identity;
using IT.Network.Security;
using IT.Network.Security.Tls;
using static IT.Network.Multiplexing.Tests.TestUtil;

namespace IT.Network.Multiplexing.Tests;

public sealed class ResumableSessionTests : IAsyncDisposable
{
    private readonly TlsSecureSessionProvider _provider = new();
    private readonly IdentityKey _client = IdentityKey.Generate();
    private readonly IdentityKey _server = IdentityKey.Generate();
    private readonly ResumptionTicketStore _store = new();
    private readonly ConcurrentQueue<ResumableSession> _accepted = new();
    private readonly ConcurrentQueue<SecureSession> _serverTransports = new();
    private readonly ConcurrentQueue<Exception> _acceptErrors = new();
    private readonly List<Socket> _sockets = [];
    private ResumableSessionListener _listener;
    private volatile bool _allowReconnect = true;
    private int _reconnects;
    private int _ticketsOffered;

    public ResumableSessionTests()
    {
        _listener = new ResumableSessionListener(_store, Fast);
    }

    private static ResumableSessionOptions Fast { get; } = new() { RecoveryWindow = TimeSpan.FromSeconds(10), InitialReconnectDelay = TimeSpan.FromMilliseconds(20), MaxReconnectDelay = TimeSpan.FromMilliseconds(200) };

    public async ValueTask DisposeAsync()
    {
        await _listener.DisposeAsync();
        lock (_sockets)
        {
            foreach (var s in _sockets)
            {
                s.Dispose();
            }
        }

        _client.Dispose();
        _server.Dispose();
    }

    [Fact]
    public async Task Interrupted_stream_transfer_resumes_byte_exact_over_fresh_resumed_handshakes()
    {
        var (client, server) = await StartAsync();
        await using var a = new Multiplexer(client);
        await using var b = new Multiplexer(server);
        using var files = b.Listen("file");
        a.Start();
        b.Start();

        var accept = MuxStream.AcceptAsync(files, cancellationToken: Ct);
        await using var upload = await MuxStream.OpenAsync(a, "file", cancellationToken: Ct).WithTimeout();
        await using var download = await accept.WithTimeout();
        var data = Payload(6 * 1024 * 1024);
        var write = Task.Run(async () =>
        {
            for (var i = 0; i < data.Length; i += 256 * 1024)
            {
                await upload.WriteAsync(data.AsMemory(i, 256 * 1024), Ct);
            }

            await upload.CompleteWritesAsync(Ct);
        }, Ct);

        using var received = new MemoryStream();
        var buffer = new byte[64 * 1024];
        var kills = 0;
        while (true)
        {
            var n = await download.ReadAsync(buffer, Ct).AsTask().WithTimeout();
            if (n == 0)
            {
                break;
            }

            received.Write(buffer, 0, n);
            if ((kills == 0 && received.Length > 1024 * 1024) || (kills == 1 && received.Length > 4 * 1024 * 1024))
            {
                kills++;
                KillTransports();
            }
        }

        await write.WithTimeout();
        Assert.Equal(2, kills);
        Assert.Equal(data, received.ToArray());
        Assert.True(client.Recoveries >= 2);
        Assert.True(server.Recoveries >= 2);
        Assert.True(Volatile.Read(ref _ticketsOffered) >= 2);

        // Every replacement transport ran a fresh hybrid key exchange, authenticated with a single-use ticket.
        var transports = _serverTransports.ToArray();
        Assert.All(transports, t => Assert.Equal("SecP384r1MLKEM1024", t.Parameters.KeyExchangeGroup));
        Assert.False(transports[0].IsResumed);
        Assert.All(transports.Skip(1), t => Assert.True(t.IsResumed));
        Assert.True(client.Transport!.IsResumed);
    }

    [Fact]
    public async Task Rpc_in_flight_during_transport_loss_runs_exactly_once()
    {
        var (client, server) = await StartAsync();
        await using var a = new Multiplexer(client);
        await using var b = new Multiplexer(server);
        using var listener = b.Listen("rpc");
        a.Start();
        b.Start();

        var accept = listener.AcceptAsync(cancellationToken: Ct);
        var clientChannel = await a.OpenChannelAsync("rpc", cancellationToken: Ct).WithTimeout();
        await using var rpcServer = new RpcChannel(await accept.WithTimeout());
        var calls = 0;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rpcServer.Register("transfer-funds", async (payload, ct) =>
        {
            Interlocked.Increment(ref calls);
            started.TrySetResult();
            await release.Task.WaitAsync(ct);
            return Utf8("done:" + Text(payload));
        });
        rpcServer.Start();
        await using var rpcClient = new RpcChannel(clientChannel);
        rpcClient.Start();

        var call = rpcClient.InvokeAsync("transfer-funds", Utf8("42"), Ct);
        await started.Task.WithTimeout();
        KillTransports();
        await WaitForAsync(() => client.Recoveries >= 1 && client.State == ResumableSessionState.Connected);
        release.SetResult();

        Assert.Equal("done:42", Text(await call.WithTimeout()));
        Assert.Equal(1, Volatile.Read(ref calls));
    }

    [Fact]
    public async Task Expired_recovery_window_reports_unknown_outcome_without_replay()
    {
        var options = new ResumableSessionOptions { RecoveryWindow = TimeSpan.FromMilliseconds(600), InitialReconnectDelay = TimeSpan.FromMilliseconds(20), MaxReconnectDelay = TimeSpan.FromMilliseconds(50) };
        await _listener.DisposeAsync();
        _listener = new ResumableSessionListener(_store, options);
        var (client, server) = await StartAsync(options);
        await using var a = new Multiplexer(client);
        await using var b = new Multiplexer(server);
        using var listener = b.Listen("rpc");
        a.Start();
        b.Start();

        var accept = listener.AcceptAsync(cancellationToken: Ct);
        var clientChannel = await a.OpenChannelAsync("rpc", cancellationToken: Ct).WithTimeout();
        await using var rpcServer = new RpcChannel(await accept.WithTimeout());
        var calls = 0;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rpcServer.Register("charge", async (_, ct) =>
        {
            Interlocked.Increment(ref calls);
            started.TrySetResult();
            await Task.Delay(System.Threading.Timeout.InfiniteTimeSpan, ct);
            return default;
        });
        rpcServer.Start();
        await using var rpcClient = new RpcChannel(clientChannel);
        rpcClient.Start();

        var call = rpcClient.InvokeAsync("charge", Utf8("once"), Ct);
        await started.Task.WithTimeout();
        _allowReconnect = false;
        KillTransports();

        var error = await Assert.ThrowsAsync<MultiplexerException>(() => call.WithTimeout());
        Assert.Contains("not retried", error.Message, StringComparison.Ordinal);
        var failed = await Assert.ThrowsAsync<MultiplexerException>(() => a.Completion.WithTimeout());
        Assert.Equal(MultiplexerError.TransportLost, failed.Error);
        Assert.Equal(ResumableSessionError.RecoveryWindowExpired, Assert.IsType<ResumableSessionException>(failed.InnerException).Error);
        await WaitForAsync(() => server.State == ResumableSessionState.Closed);
        Assert.Equal(1, Volatile.Read(ref calls));
        Assert.Equal(0, _store.Count);
    }

    [Fact]
    public async Task Unacked_bytes_are_bounded_and_writes_wait_while_suspended()
    {
        var options = new ResumableSessionOptions { MaxUnackedBytes = 128 * 1024, MaxUnackedBytesPerChannel = 64 * 1024, InitialReconnectDelay = TimeSpan.FromMilliseconds(20), MaxReconnectDelay = TimeSpan.FromMilliseconds(50) };
        var (client, server) = await StartAsync(options);
        await using var _ = client;
        await using var __ = server;

        _allowReconnect = false;
        KillTransports();
        await WaitForAsync(() => client.State == ResumableSessionState.Suspended);

        var data = Payload(400 * 1024);
        var write = client.WriteAsync(data, Ct).AsTask();
        await Task.Delay(300, Ct);
        Assert.False(write.IsCompleted);
        Assert.Equal(128 * 1024, client.UnackedBytes);

        _allowReconnect = true;
        var received = new byte[data.Length];
        var read = server.ReadExactlyAsync(received, Ct).AsTask();
        await write.WithTimeout();
        await read.WithTimeout();
        Assert.Equal(data, received);

        // The transfer can finish before the kill, so the recovery it forces may still be running.
        await WaitForAsync(() => client.Recoveries >= 1 && client.State == ResumableSessionState.Connected);
    }

    [Fact]
    public async Task Duplicates_are_dropped_and_gaps_fail_the_session()
    {
        var transport = await NewTransportAsync(null);
        var id = Enumerable.Repeat((byte)7, 32).ToArray();
        await ResumableSession.WriteHelloAsync(transport, 0, id, 0, Ct);
        var reply = await ResumableSession.ReadHelloAsync(transport, TimeSpan.FromSeconds(10), Ct);
        Assert.Equal(2, reply.Kind);
        var server = await DequeueAcceptedAsync();

        await transport.WriteAsync(DataRecord(0, "abc"), Ct);
        await transport.WriteAsync(DataRecord(1, "bcde"), Ct);
        await transport.WriteAsync(DataRecord(0, "ab"), Ct);
        await transport.FlushAsync(Ct);
        var buffer = new byte[5];
        await server.ReadExactlyAsync(buffer, Ct).AsTask().WithTimeout();
        Assert.Equal("abcde", Text(buffer));

        await transport.WriteAsync(DataRecord(9, "x"), Ct);
        await transport.FlushAsync(Ct);
        var error = await Assert.ThrowsAsync<ResumableSessionException>(async () => await server.ReadAsync(new byte[1], Ct).AsTask().WithTimeout());
        Assert.Equal(ResumableSessionError.ProtocolViolation, error.Error);
        Assert.Equal(ResumableSessionState.Closed, server.State);
        await transport.DisposeAsync();
    }

    [Fact]
    public async Task Resumption_is_rejected_for_another_peer_unknown_session_or_foreign_ticket()
    {
        var (client, server) = await StartAsync();
        await using var _ = client;
        await using var __ = server;
        var id = client.SessionId.ToArray();

        // A different authenticated peer that learned the session id cannot take the session over.
        using (var intruder = IdentityKey.Generate())
        {
            var (c, s) = await LoopbackPairAsync();
            var acceptTransport = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
            await using var other = await _provider.ConnectAsync(c, intruder, _server.PeerId, cancellationToken: Ct).WithTimeout();
            var serverTransport = await acceptTransport.WithTimeout();
            var attach = _listener.AcceptAsync(serverTransport, Ct);
            await ResumableSession.WriteHelloAsync(other, 1, id, 0, Ct);
            Assert.Equal(ResumableSessionError.PeerMismatch, (await Assert.ThrowsAsync<ResumableSessionException>(() => attach.WithTimeout())).Error);
        }

        // An unknown session id is answered with "unknown session".
        var unknown = await NewTransportAsync(null);
        await ResumableSession.WriteHelloAsync(unknown, 1, new byte[32], 0, Ct);
        Assert.Equal(3, (await ResumableSession.ReadHelloAsync(unknown, TimeSpan.FromSeconds(10), Ct)).Kind);
        await unknown.DisposeAsync();

        // A ticket issued for another context resumes the TLS session but cannot attach to this logical session.
        var (fc, fs) = await LoopbackPairAsync();
        var acceptPlain = _provider.AcceptAsync(fs, _server, cancellationToken: Ct);
        await using var plainClient = await _provider.ConnectAsync(fc, _client, _server.PeerId, cancellationToken: Ct).WithTimeout();
        await using var plainServer = await acceptPlain.WithTimeout();
        using var foreign = ResumptionTicket.Decode(_store.Issue(plainServer, "other"u8), plainClient);
        var resumed = await NewTransportAsync(foreign);
        Assert.True(resumed.IsResumed);
        await ResumableSession.WriteHelloAsync(resumed, 1, id, 0, Ct);
        Assert.Equal(3, (await ResumableSession.ReadHelloAsync(resumed, TimeSpan.FromSeconds(10), Ct)).Kind);
        await resumed.DisposeAsync();

        Assert.Equal(ResumableSessionState.Connected, server.State);
        Assert.Equal(0, server.Recoveries);
        Assert.Contains(_acceptErrors, e => e is ResumableSessionException { Error: ResumableSessionError.SessionUnknown });
    }

    [Fact]
    public async Task Unknown_session_after_responder_restart_fails_fast_as_transport_lost()
    {
        var (client, server) = await StartAsync();
        await using var a = new Multiplexer(client);
        a.Start();

        // The responder restarts: the new listener has never seen the session and the old one does not answer.
        await using var old = _listener;
        _listener = new ResumableSessionListener(_store, Fast);
        KillTransports();
        var failed = await Assert.ThrowsAsync<MultiplexerException>(() => a.Completion.WithTimeout());
        Assert.Equal(MultiplexerError.TransportLost, failed.Error);
        Assert.Equal(ResumableSessionError.SessionUnknown, Assert.IsType<ResumableSessionException>(failed.InnerException).Error);
    }

    [Fact]
    public async Task Stale_ticket_falls_back_to_a_full_handshake()
    {
        var store = new ResumptionTicketStore(TimeSpan.FromSeconds(1));
        await _listener.DisposeAsync();
        _listener = new ResumableSessionListener(store, Fast);
        var (client, server) = await StartAsync(store: store);
        await using var _ = client;
        await using var __ = server;

        await Task.Delay(1500, Ct);
        KillTransports();
        await WaitForAsync(() => client.Recoveries >= 1 && client.State == ResumableSessionState.Connected);
        Assert.False(client.Transport!.IsResumed);

        await client.WriteAsync(Utf8("after"), Ct);
        var buffer = new byte[5];
        await server.ReadExactlyAsync(buffer, Ct).AsTask().WithTimeout();
        Assert.Equal("after", Text(buffer));
    }

    [Fact]
    public async Task Concurrent_migrations_and_transport_loss_keep_the_stream_intact()
    {
        var (client, server) = await StartAsync();
        await using var _ = client;
        await using var __ = server;
        var data = Payload(3 * 1024 * 1024);
        var write = Task.Run(async () =>
        {
            for (var i = 0; i < data.Length; i += 32 * 1024)
            {
                await client.WriteAsync(data.AsMemory(i, 32 * 1024), Ct);
            }
        }, Ct);

        var migrations = Enumerable.Range(0, 3).Select(_ => Task.Run(async () =>
        {
            var transport = await NewTransportAsync(null);
            await client.MigrateAsync(transport, Ct);
        }, Ct)).ToList();
        var received = new byte[data.Length];
        var read = server.ReadExactlyAsync(received, Ct).AsTask();
        await Task.Delay(50, Ct);
        KillTransports();
        await Task.WhenAll(migrations.Select(m => m.ContinueWith(static _ => { }, TaskScheduler.Default))).WithTimeout();
        await write.WithTimeout();
        await read.WithTimeout();
        Assert.Equal(data, received);

        // The transfer can finish before the kill, so the recovery it forces may still be running.
        await WaitForAsync(() => client.Recoveries >= 1 && client.State == ResumableSessionState.Connected);
    }

    [Fact]
    public async Task Migrate_with_connect_uses_the_latest_ticket_and_keeps_the_old_transport_on_failure()
    {
        var (client, server) = await StartAsync();
        await using var _ = client;
        await using var __ = server;
        var buffer = new byte[3];

        // The responder sends a ticket first on every transport, so once the client reads later bytes it holds one.
        async Task EchoAsync(string text)
        {
            await server.WriteAsync(Utf8(text), Ct);
            await client.ReadExactlyAsync(buffer, Ct).AsTask().WithTimeout();
            Assert.Equal(text, Text(buffer));
        }

        await EchoAsync("one");
        var original = client.Transport;
        Assert.NotNull(original);

        // A failed connect leaves the session on its transport, and a ticket it never presented is kept.
        ResumptionTicket? offered = null;
        await Assert.ThrowsAsync<IOException>(() => client.MigrateAsync((ticket, _) =>
        {
            offered = ticket;
            throw new IOException("No direct path (test).");
        }, Ct)).WithTimeout();
        Assert.NotNull(offered);
        Assert.False(offered.IsConsumed);
        Assert.Same(original, client.Transport);
        Assert.Equal(ResumableSessionState.Connected, client.State);
        await client.WriteAsync(Utf8("two"), Ct);
        await server.ReadExactlyAsync(buffer, Ct).AsTask().WithTimeout();
        Assert.Equal("two", Text(buffer));

        // The next move gets the same ticket and resumes with a fresh hybrid handshake; bytes continue.
        var resumed = false;
        await client.MigrateAsync(async (ticket, _) =>
        {
            Assert.Same(offered, ticket);
            var transport = await NewTransportAsync(ticket);
            resumed = transport.IsResumed;
            return transport;
        }, Ct).WithTimeout();
        Assert.True(resumed);
        Assert.True(offered.IsConsumed);
        Assert.NotSame(original, client.Transport);
        Assert.Equal(1, client.Recoveries);
        await EchoAsync("tri");

        // A connect that consumes its ticket in a failed handshake leaves no ticket; the next move does a full handshake.
        await Assert.ThrowsAsync<IOException>(() => client.MigrateAsync((ticket, _) =>
        {
            Assert.NotNull(ticket);
            ticket.Dispose();
            throw new IOException("Handshake failed after presenting the ticket (test).");
        }, Ct)).WithTimeout();
        await client.MigrateAsync(async (ticket, _) =>
        {
            Assert.Null(ticket);
            return await NewTransportAsync(null);
        }, Ct).WithTimeout();
        Assert.Equal(2, client.Recoveries);
        await client.WriteAsync(Utf8("end"), Ct);
        await server.ReadExactlyAsync(buffer, Ct).AsTask().WithTimeout();
        Assert.Equal("end", Text(buffer));
    }
    [Fact]
    public async Task Migrate_with_connect_is_rejected_for_responders_and_closed_sessions()
    {
        var (client, server) = await StartAsync();
        await using var __ = server;
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.MigrateAsync((_, _) => throw new InvalidOperationException("unreachable"), Ct));
        await client.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.MigrateAsync((_, _) => throw new InvalidOperationException("unreachable"), Ct));
    }

    [Fact]
    public async Task Graceful_close_reaches_the_peer_as_end_of_stream()
    {
        var (client, server) = await StartAsync();
        await client.WriteAsync(Utf8("bye"), Ct);
        await client.DisposeAsync();
        var buffer = new byte[16];
        var total = 0;
        int n;
        while ((n = await server.ReadAsync(buffer.AsMemory(total), Ct).AsTask().WithTimeout()) > 0)
        {
            total += n;
        }

        Assert.Equal("bye", Text(buffer.AsMemory(0, total)));
        await WaitForAsync(() => server.State == ResumableSessionState.Closed);
        Assert.Equal(0, _listener.Count);
        Assert.Equal(0, _store.Count);
    }

    private static byte[] DataRecord(long offset, string text)
    {
        var data = Utf8(text);
        var record = new byte[13 + data.Length];
        record[0] = 1;
        BitConverter.TryWriteBytes(record.AsSpan(1), (ulong)offset);
        BitConverter.TryWriteBytes(record.AsSpan(9), (uint)data.Length);
        data.CopyTo(record, 13);
        return record;
    }

    private async Task<(ResumableSession Client, ResumableSession Server)> StartAsync(ResumableSessionOptions? options = null, ResumptionTicketStore? store = null)
    {
        var transport = await NewTransportAsync(null, store);
        var client = await ResumableSession.ConnectAsync(transport, async (ticket, ct) =>
        {
            if (!_allowReconnect)
            {
                throw new IOException("Network unavailable (test).");
            }

            Interlocked.Increment(ref _reconnects);
            if (ticket is not null)
            {
                Interlocked.Increment(ref _ticketsOffered);
            }

            return await NewTransportAsync(ticket, store);
        }, options ?? Fast, cancellationToken: Ct).WithTimeout();
        return (client, await DequeueAcceptedAsync());
    }

    private async Task<ResumableSession> DequeueAcceptedAsync()
    {
        await WaitForAsync(() => !_accepted.IsEmpty);
        Assert.True(_accepted.TryDequeue(out var session));
        return session;
    }

    private async Task<SecureSession> NewTransportAsync(ResumptionTicket? ticket, ResumptionTicketStore? store = null)
    {
        var (c, s) = await LoopbackPairAsync();
        var serverOptions = new SecureSessionOptions { ResumptionTickets = store ?? _store };
        _ = Task.Run(async () =>
        {
            try
            {
                var transport = await _provider.AcceptAsync(s, _server, serverOptions, Ct);
                _serverTransports.Enqueue(transport);
                if (await _listener.AcceptAsync(transport, Ct) is { } session)
                {
                    _accepted.Enqueue(session);
                }
            }
            catch (Exception ex)
            {
                _acceptErrors.Enqueue(ex);
            }
        }, Ct);

        return ticket is null
            ? await _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct).WithTimeout()
            : await _provider.ResumeAsync(c, _client, ticket, cancellationToken: Ct).WithTimeout();
    }

    private void KillTransports()
    {
        lock (_sockets)
        {
            foreach (var s in _sockets)
            {
                s.Close(0);
            }

            _sockets.Clear();
        }
    }

    private async Task<(NetworkStream Client, NetworkStream Server)> LoopbackPairAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        var accept = listener.AcceptSocketAsync(Ct);
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, Ct);
        var server = await accept;
        server.NoDelay = true;
        lock (_sockets)
        {
            _sockets.Add(client);
            _sockets.Add(server);
        }

        return (new NetworkStream(client, ownsSocket: true), new NetworkStream(server, ownsSocket: true));
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TestUtil.Timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "Condition not reached in time.");
            await Task.Delay(10, Ct);
        }
    }
}
