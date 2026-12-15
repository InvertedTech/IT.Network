using System.Net;
using System.Net.Sockets;
using IT.Identity;
using IT.Identity.Trust;
using IT.Network.Discovery;
using IT.Network.Security;
using IT.Network.Security.Tls;
using static IT.Network.Multiplexing.Tests.TestUtil;

namespace IT.Network.Multiplexing.Tests;

public sealed class SecureSessionTests : IDisposable
{
    private readonly TlsSecureSessionProvider _provider = new();
    private readonly IdentityKey _client = IdentityKey.Generate();
    private readonly IdentityKey _server = IdentityKey.Generate();

    public void Dispose()
    {
        _client.Dispose();
        _server.Dispose();
    }

    [Fact]
    public async Task Channels_streams_and_rpc_run_over_a_post_quantum_session()
    {
        var (clientSession, serverSession) = await PairAsync();
        await using var client = new Multiplexer(clientSession);
        await using var server = new Multiplexer(serverSession);
        using var listener = server.Listen("chat");
        using var files = server.Listen("file");
        client.Start();
        server.Start();

        var accept = listener.AcceptAsync(Utf8("hi"), Ct);
        var x = await client.OpenChannelAsync("chat", handshake: Utf8("hello"), cancellationToken: Ct).WithTimeout();
        var y = await accept.WithTimeout();
        await x.SendAsync(7, Utf8("over pqc"), Ct);
        await ProtomuxInteropTests.AssertMessage(y, 7, Utf8("over pqc"));

        var streamAccept = MuxStream.AcceptAsync(files, cancellationToken: Ct);
        await using var upload = await MuxStream.OpenAsync(client, "file", cancellationToken: Ct).WithTimeout();
        await using var download = await streamAccept.WithTimeout();
        var data = Payload(3 * 1024 * 1024);
        var write = Task.Run(async () =>
        {
            await upload.WriteAsync(data, Ct);
            await upload.CompleteWritesAsync(Ct);
        }, Ct);
        using var received = new MemoryStream();
        await download.CopyToAsync(received, Ct).WithTimeout();
        await write.WithTimeout();
        Assert.Equal(data, received.ToArray());
    }

    [Fact]
    public async Task Contact_records_are_exchanged_and_verified_over_rpc()
    {
        var (clientSession, serverSession) = await PairAsync();
        await using var client = new Multiplexer(clientSession);
        await using var server = new Multiplexer(serverSession);
        using var listener = server.ListenProtocol(ContactRecordExchange.Descriptor);
        client.Start();
        server.Start();

        var now = DateTimeOffset.UtcNow;
        var own = ContactRecord.Create(_server, 3, [new ContactAddress("tcp-test", "127.0.0.1:1"u8)], now, now.AddHours(1));
        using var other = IdentityKey.Generate();
        var forged = ContactRecord.Create(other, 1, [new ContactAddress("tcp-test", "127.0.0.1:2"u8)], now, now.AddHours(1));

        var accept = listener.AcceptAsync(cancellationToken: Ct);
        await using var clientChannel = await client.OpenProtocolAsync(ContactRecordExchange.Descriptor, cancellationToken: Ct).WithTimeout();
        await using var serverChannel = await accept.WithTimeout();
        await using var rpcServer = new RpcChannel(serverChannel.Channel);
        // A misbehaving server answers a request for the client's own identity with another peer's record.
        ContactRecordExchange.AddServer(rpcServer, peer => peer.Equals(_server.PeerId) ? own : peer.Equals(_client.PeerId) ? forged : null);
        rpcServer.Start();
        await using var rpcClient = new RpcChannel(clientChannel.Channel);
        rpcClient.Start();

        var store = new ContactRecordStore();
        Assert.Equal(ContactRecordAddResult.Added, await ContactRecordExchange.FetchAsync(rpcClient, _server.PeerId, store, Ct).WithTimeout());
        Assert.Equal(ContactRecordAddResult.Invalid, await ContactRecordExchange.FetchAsync(rpcClient, _client.PeerId, store, Ct).WithTimeout());
        Assert.Null(await ContactRecordExchange.FetchAsync(rpcClient, other.PeerId, store, Ct).WithTimeout());
        var ex = await Assert.ThrowsAsync<RpcException>(() => rpcClient.InvokeAsync(ContactRecordExchange.GetMethod, Utf8("not a peer id"), Ct).WithTimeout());
        Assert.Equal((uint)RpcErrorCode.InvalidRequest, ex.Code);
    }

    [Fact]
    public async Task A_session_rejected_by_the_dialer_ends_the_responders_multiplexer_promptly()
    {
        // TLS 1.3: the responder's handshake completes before the dialer rejects it (Phase 5 carry-forward).
        var (c, s) = await LoopbackPairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        var rejectAll = new SecureSessionOptions
        {
            TrustProvider = new BlocklistTrustProvider([_server.PeerId]),
        };
        var connect = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.ConnectAsync(c, _client, _server.PeerId, rejectAll, Ct));
        Assert.Equal(SecureSessionError.PeerRejected, connect.Error);

        var session = await accept.WithTimeout();
        await using var mux = new Multiplexer(session);
        mux.Start();
        await Assert.ThrowsAnyAsync<Exception>(() => mux.Completion.WaitAsync(TimeSpan.FromSeconds(5), Ct));
        Assert.True(mux.Completion.IsCompleted);
        var ex = await Assert.ThrowsAsync<MultiplexerException>(() => mux.OpenChannelAsync("x", cancellationToken: Ct));
        Assert.True(ex.Error is MultiplexerError.MultiplexerClosed or MultiplexerError.SessionFailed, ex.Error.ToString());
    }

    [Fact]
    public void Only_secure_sessions_can_be_multiplexed()
    {
        var constructors = typeof(Multiplexer).GetConstructors();
        Assert.NotEmpty(constructors);
        Assert.All(constructors, ctor => Assert.Contains(ctor.GetParameters()[0].ParameterType, new[] { typeof(SecureSession), typeof(ResumableSession) }));

        // A resumable session can only be created over authenticated secure sessions.
        Assert.Empty(typeof(ResumableSession).GetConstructors());
        Assert.All(typeof(ResumableSession).GetMethods().Where(m => m.IsStatic && m.ReturnType == typeof(Task<ResumableSession>)),
            m => Assert.Equal(typeof(SecureSession), m.GetParameters()[0].ParameterType));
    }

    [Fact]
    public async Task A_legacy_plaintext_protomux_peer_is_refused_by_the_secure_listener()
    {
        ProtomuxOracle.RequireOrSkip();
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        await using var oracle = ProtomuxOracle.Start("peer", ((IPEndPoint)tcp.LocalEndpoint).Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        using var socket = await tcp.AcceptSocketAsync(Ct).AsTask().WithTimeout();
        await using var stream = new NetworkStream(socket, ownsSocket: true);

        // The JS peer speaks plaintext Protomux immediately; the secure responder must refuse it, never multiplex it.
        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.AcceptAsync(stream, _server, cancellationToken: Ct).WithTimeout());
        Assert.NotEqual(SecureSessionError.PeerRejected, ex.Error);
    }

    private async Task<(SecureSession Client, SecureSession Server)> PairAsync()
    {
        var (c, s) = await LoopbackPairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        var client = await _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct).WithTimeout();
        return (client, await accept.WithTimeout());
    }

    private static async Task<(NetworkStream Client, NetworkStream Server)> LoopbackPairAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        var accept = listener.AcceptSocketAsync(Ct);
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, Ct);
        var server = await accept;
        server.NoDelay = true;
        return (new NetworkStream(client, ownsSocket: true), new NetworkStream(server, ownsSocket: true));
    }
}
