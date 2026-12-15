using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Channels;

using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT;

/// <summary>The native side of a listening server. Native pointer access is confined to the loop thread.</summary>
internal sealed class ServerCore : NativeOperation
{
    private readonly Channel<StreamCore> _accepted = Channel.CreateUnbounded<StreamCore>(new UnboundedChannelOptions { SingleWriter = false });
    private readonly TaskCompletionSource _listening = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Func<HyperDhtFirewallRequest, bool>? _firewall;
    private readonly int _backlog;
    private unsafe hyperdht_server_s* _server; // loop thread only; null once closed or consumed
    private int _pending; // opening + queued connections

    private ServerCore(HyperDhtNode node, byte[] publicKey, HyperDhtServerOptions options)
        : base(node)
    {
        PublicKey = publicKey;
        _firewall = options.Firewall;
        _backlog = options.AcceptBacklog;
    }

    public byte[] PublicKey { get; }

    public Task Listening => _listening.Task;

    public Task Closed => _closed.Task;

    /// <summary>Loop thread: creates the native server and starts listening.</summary>
    public static unsafe ServerCore Start(HyperDhtNode node, hyperdht_s* dht, HyperDhtKeyPair keyPair, HyperDhtServerOptions options)
    {
        hyperdht_keypair_t nativeKeyPair = default;
        try
        {
            keyPair.CopyTo(&nativeKeyPair);
            var server = HyperDhtNative.hyperdht_server_create(dht);
            if (server is null)
            {
                throw HyperDhtException.Create("hyperdht_server_create", HyperDhtErrorDomain.Unavailable, 0);
            }

            var core = new ServerCore(node, keyPair.PublicKey.ToArray(), options) { _server = server };
            if (core._firewall is not null)
            {
                HyperDhtNative.hyperdht_server_set_firewall(server, &OnFirewall, core.UserData);
            }

            if (!options.Holepunch)
            {
                HyperDhtNative.hyperdht_server_set_holepunch_enabled(server, 0);
            }

            if (options.RelayThrough is { } relayThrough)
            {
                // The native default for the relay keep-alive is 5 s; 0 would disable it on the server.
                var keepAlive = (ulong)(options.RelayKeepAlive?.TotalMilliseconds ?? 5000);
                fixed (byte* relay = relayThrough.Span)
                {
                    HyperDhtNative.hyperdht_server_set_relay_through(server, relay, keepAlive);
                }
            }

            HyperDhtNative.hyperdht_server_on_listening(server, &OnListening, core.UserData);
            var rc = HyperDhtNative.hyperdht_server_listen(server, &nativeKeyPair, &OnConnection, core.UserData);
            if (rc != 0)
            {
                core._server = null;
                HyperDhtNative.hyperdht_server_close(server, null, null);
                core.Release();
                throw HyperDhtException.Create("hyperdht_server_listen", HyperDhtErrorDomain.Call, rc);
            }

            return core;
        }
        finally
        {
            HyperDhtNative.hyperdht_keypair_zero(&nativeKeyPair);
        }
    }

    public async ValueTask<StreamCore> AcceptAsync(CancellationToken cancellationToken)
    {
        try
        {
            var stream = await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            Interlocked.Decrement(ref _pending);
            return stream;
        }
        catch (ChannelClosedException ex)
        {
            throw new ObjectDisposedException("The server is closed.", ex);
        }
    }

    /// <summary>Stops listening (withdrawing the announcement) and aborts connections not yet accepted.</summary>
    public async Task CloseAsync()
    {
        try
        {
            await Node.Loop.InvokeAsync(CloseOnLoop).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Node teardown closes the server and completes Closed.
        }

        await DrainQueueAsync().ConfigureAwait(false);
        await _closed.Task.ConfigureAwait(false);
    }

    public override unsafe void OnNodeShutdown()
    {
        // hyperdht_destroy closes every server; the handle must not be used afterwards.
        _server = null;
        _accepted.Writer.TryComplete();
    }

    public override void OnLoopStopped(Exception reason)
    {
        _listening.TrySetException(reason);
        _ = _listening.Task.Exception;
        _accepted.Writer.TryComplete();
        _closed.TrySetResult();
        Release();
    }

    private unsafe void CloseOnLoop()
    {
        _accepted.Writer.TryComplete();
        var server = _server;
        if (server is null)
        {
            _closed.TrySetResult();
            Release();
            return;
        }

        _server = null;
        HyperDhtNative.hyperdht_server_close(server, &OnClosed, UserData);
    }

    private async Task DrainQueueAsync()
    {
        while (_accepted.Reader.TryRead(out var stream))
        {
            Interlocked.Decrement(ref _pending);
            await stream.AbortAsync().ConfigureAwait(false);
        }
    }

    private async Task AcceptWhenOpenAsync(StreamCore stream)
    {
        try
        {
            await stream.Opened.ConfigureAwait(false);
        }
        catch (IOException)
        {
            Interlocked.Decrement(ref _pending);
            return;
        }

        HyperDhtLog.StreamOpened(Node.Logger, HyperDhtLog.KeyPrefix(stream.RemotePublicKey), stream.RemoteEndPoint?.ToString(), stream.IsInitiator);
        if (!_accepted.Writer.TryWrite(stream))
        {
            Interlocked.Decrement(ref _pending);
            await stream.AbortAsync().ConfigureAwait(false);
        }
    }

    private unsafe void HandleConnection(hyperdht_connection_t* connection)
    {
        var dht = Node.Instance.PointerOnLoop;
        if (_server is null || dht is null)
        {
            return;
        }

        var stream = StreamCore.Open(Node, dht, connection);
        if (stream is null)
        {
            return;
        }

        if (Interlocked.Increment(ref _pending) > _backlog)
        {
            Interlocked.Decrement(ref _pending);
            HyperDhtLog.BacklogFull(Node.Logger, HyperDhtLog.KeyPrefix(stream.RemotePublicKey));
            stream.AbortOnLoop();
            return;
        }

        _ = AcceptWhenOpenAsync(stream);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnConnection(hyperdht_connection_t* connection, void* userdata)
    {
        var core = Find<ServerCore>(userdata);
        if (core is null)
        {
            return;
        }

        try
        {
            core.HandleConnection(connection);
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(core.Node.Logger, "server connection", ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnListening(void* userdata) => Find<ServerCore>(userdata)?._listening.TrySetResult();

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnClosed(void* userdata)
    {
        var core = Find<ServerCore>(userdata);
        if (core is null)
        {
            return;
        }

        core._listening.TrySetException(new ObjectDisposedException("The server is closed."));
        _ = core._listening.Task.Exception;
        core._closed.TrySetResult();
        core.Release();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OnFirewall(byte* remotePublicKey, sbyte* peerHost, ushort peerPort, void* userdata)
    {
        var core = Find<ServerCore>(userdata);
        if (core?._firewall is null || remotePublicKey is null)
        {
            return 1;
        }

        try
        {
            var host = Marshal.PtrToStringUTF8((nint)peerHost);
            var endPoint = IPAddress.TryParse(host, out var address) ? new IPEndPoint(address, peerPort) : new IPEndPoint(IPAddress.None, peerPort);
            var request = new HyperDhtFirewallRequest(new ReadOnlySpan<byte>(remotePublicKey, HyperDhtKeyPair.PublicKeyLength).ToArray(), endPoint);
            return core._firewall(request) ? 0 : 1;
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(core.Node.Logger, "server firewall", ex);
            return 1;
        }
    }
}

/// <summary>A server listening on the DHT under a key pair. Accept connections with <see cref="AcceptAsync"/>.</summary>
/// <remarks>
/// Disposal stops listening (withdrawing the announcement), waits for the native close and aborts connections that were
/// not yet accepted. Already-accepted streams are owned by the caller and stay open.
/// </remarks>
public sealed class HyperDhtServer : IAsyncDisposable
{
    private readonly ServerCore _core;
    private int _disposed;

    internal HyperDhtServer(ServerCore core)
    {
        _core = core;
    }

    /// <summary>The public key peers connect to.</summary>
    public ReadOnlyMemory<byte> PublicKey => _core.PublicKey;

    /// <summary>Completes when the native server has closed (disposal or node teardown).</summary>
    public Task Completion => _core.Closed;

    internal Task Listening => _core.Listening;

    /// <summary>Waits for the next incoming connection whose encrypted stream is open.</summary>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <exception cref="ObjectDisposedException">The server is closed.</exception>
    public async ValueTask<HyperDhtStream> AcceptAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return new HyperDhtStream(await _core.AcceptAsync(cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Stops listening and waits for the native server to close. Idempotent.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            await _core.CloseAsync().ConfigureAwait(false);
        }

        await _core.Closed.ConfigureAwait(false);
    }
}
