using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

using IT.HyperDHT.Native;
using IT.HyperDHT.Native.Interop;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.HyperDHT;

internal enum HyperDhtNodeEvent
{
    Bootstrapped,
    NetworkChanged,
    NetworkUpdated,
    Persistent,
}

/// <summary>A point-in-time snapshot of a node's native state.</summary>
/// <param name="IsOnline">Whether the node currently considers itself online.</param>
/// <param name="IsBootstrapped">Whether the initial bootstrap has completed.</param>
/// <param name="IsPersistent">Whether the node is a persistent (non-ephemeral) DHT node.</param>
/// <param name="IsDegraded">Whether the native node reports degraded connectivity.</param>
/// <param name="Port">The bound UDP port.</param>
/// <param name="PublicEndPoint">The address the network sees, when known (from NAT sampling).</param>
public sealed record HyperDhtNodeState(bool IsOnline, bool IsBootstrapped, bool IsPersistent, bool IsDegraded, ushort Port, IPEndPoint? PublicEndPoint);

/// <summary>
/// Cumulative NAT traversal counters of a node (JS <c>dht.stats</c>). Holepunch counts are successful connects by the
/// strategy used: both sides consistent NAT, a random NAT on either side, or an open side (direct, no probing).
/// </summary>
/// <param name="PunchesConsistent">Connects punched with both sides behind consistent NAT.</param>
/// <param name="PunchesRandom">Connects punched with a random NAT on either side.</param>
/// <param name="PunchesOpen">Connects where either side was open (no probing).</param>
/// <param name="RelayAttempts">Relayed connection attempts.</param>
/// <param name="RelaySuccesses">Relayed connections that succeeded.</param>
/// <param name="RelayAborts">Relayed connections that were aborted.</param>
public sealed record HyperDhtNodeStatistics(int PunchesConsistent, int PunchesRandom, int PunchesOpen, int RelayAttempts, int RelaySuccesses, int RelayAborts);

/// <summary>
/// A raw HyperDHT node: connect and listen by public key, discovery, announce and DHT storage. Each node owns one native
/// instance on a dedicated event-loop thread.
/// </summary>
/// <remarks>
/// <para>This is the legacy-compatible raw transport. Its Noise/SecretStream encryption is classical, not
/// post-quantum. High-level connections must use the PQC session layer instead.</para>
/// <para>Disposal is deterministic. It cancels pending queries, aborts open streams, then destroys the native
/// instance, which closes servers and withdraws announcements. It waits for the loop to drain, then fails any
/// remaining waiters with <see cref="ObjectDisposedException"/>.</para>
/// <para>Announce, unannounce and puts have no native cancel. Cancelling them only abandons the wait; the network
/// operation still runs to completion or until disposal.</para>
/// </remarks>
public sealed class HyperDhtNode : IAsyncDisposable
{
    // Native entry points reject a null data pointer even for zero lengths.
    private static readonly byte[] s_emptyInput = [0];

    private readonly HyperDhtInstance _instance;
    private readonly Lock _operationsLock = new();
    private readonly HashSet<NativeOperation> _operations = [];
    private readonly TaskCompletionSource _bootstrapped = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _disposeStarted;

    private HyperDhtNode(HyperDhtInstance instance, ILogger logger)
    {
        _instance = instance;
        Logger = logger;
    }

    /// <summary>Raised once the initial bootstrap completes. Raised on a thread-pool thread.</summary>
    public event EventHandler? Bootstrapped;

    /// <summary>Raised when the local network changes. Raised on a thread-pool thread.</summary>
    public event EventHandler? NetworkChanged;

    /// <summary>Raised when the node's view of its network (for example its NAT type) updates. Raised on a thread-pool thread.</summary>
    public event EventHandler? NetworkUpdated;

    /// <summary>Raised when the node becomes a persistent DHT node. Raised on a thread-pool thread.</summary>
    public event EventHandler? BecamePersistent;

    /// <summary>The public key of the node's default key pair, used by connects without an explicit key pair.</summary>
    public ReadOnlyMemory<byte> DefaultPublicKey { get; private set; }

    internal HyperDhtInstance Instance => _instance;

    internal UvLoopThread Loop => _instance.Loop;

    internal ILogger Logger { get; }

    /// <summary>Creates, binds and starts a node.</summary>
    /// <param name="options">The node configuration.</param>
    /// <param name="loggerFactory">Optional logger factory.</param>
    /// <param name="cancellationToken">Cancels creation before the native node starts.</param>
    /// <exception cref="ArgumentException">The options are invalid.</exception>
    /// <exception cref="HyperDhtNativeUnavailableException">The native library could not be loaded.</exception>
    /// <exception cref="HyperDhtNativeException">The native node failed to start or bind.</exception>
    public static Task<HyperDhtNode> CreateAsync(HyperDhtNodeOptions options, ILoggerFactory? loggerFactory = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        var config = new HyperDhtNativeConfig
        {
            Host = options.BindAddress?.ToString(),
            Port = options.Port,
            ForcePersistent = options.Persistent,
            UsePublicBootstrap = options.Network == HyperDhtNetwork.Public,
            BootstrapNodes = [.. options.BootstrapNodes.Select(static node => $"{node.Address}:{node.Port}")],
            ConnectionKeepAliveMilliseconds = ToMilliseconds(options.ConnectionKeepAlive),
        };
        return StartAsync(config, options.Network.ToString(), loggerFactory, cancellationToken);
    }

    /// <summary>
    /// Creates a bootstrap node for a private network. It is persistent and not firewalled, advertises the fixed
    /// <paramref name="endPoint"/>, derives its node id from that address, and has no upstream bootstrap list. Join
    /// further bootstrap nodes of the same network with <see cref="AddNodeAsync"/>.
    /// </summary>
    /// <param name="endPoint">A concrete IPv4 address (not 0.0.0.0) that peers use to reach this node, and a non-zero port.</param>
    /// <param name="connectionKeepAlive">Optional connection keep-alive interval.</param>
    /// <param name="bindAddress">
    /// Optional IPv4 address to bind (0.0.0.0 allowed) when the advertised address is not local, for example a cloud VM
    /// or container behind 1:1 NAT. <see langword="null"/> binds the advertised address.
    /// </param>
    /// <param name="loggerFactory">Optional logger factory.</param>
    /// <param name="cancellationToken">Cancels creation before the native node starts.</param>
    /// <exception cref="ArgumentException">The endpoint is not a concrete IPv4 address with a non-zero port, or the bind address is not IPv4.</exception>
    public static Task<HyperDhtNode> CreateBootstrapperAsync(IPEndPoint endPoint, TimeSpan? connectionKeepAlive = null, IPAddress? bindAddress = null, ILoggerFactory? loggerFactory = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        if (endPoint.AddressFamily != AddressFamily.InterNetwork || endPoint.Address.Equals(IPAddress.Any) || endPoint.Port == 0)
        {
            throw new ArgumentException("A bootstrapper needs a concrete IPv4 address and a non-zero port.", nameof(endPoint));
        }

        if (bindAddress is not null && bindAddress.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The bind address must be IPv4.", nameof(bindAddress));
        }

        var config = new HyperDhtNativeConfig
        {
            Bootstrapper = true,
            Host = endPoint.Address.ToString(),
            BootstrapperBindHost = bindAddress?.ToString(),
            Port = (ushort)endPoint.Port,
            ConnectionKeepAliveMilliseconds = ToMilliseconds(connectionKeepAlive),
        };
        return StartAsync(config, "Bootstrapper", loggerFactory, cancellationToken);
    }

    /// <summary>Computes the 32-byte BLAKE2b-256 hash used for DHT targets (for example a topic from a name).</summary>
    /// <param name="data">The data to hash.</param>
    public static unsafe byte[] Hash(ReadOnlySpan<byte> data)
    {
        HyperDhtNativeLibrary.EnsureLoaded();
        var output = new byte[32];
        // An empty span pins to null, which the native hash treats as "no input" and skips.
        fixed (byte* input = data.IsEmpty ? s_emptyInput : data)
        fixed (byte* outputPtr = output)
        {
            HyperDhtNative.hyperdht_hash(input, (nuint)data.Length, outputPtr);
        }

        return output;
    }

    /// <summary>Waits until the initial bootstrap has completed.</summary>
    /// <param name="cancellationToken">Cancels the wait.</param>
    public async Task WaitForBootstrappedAsync(CancellationToken cancellationToken = default)
    {
        if (!await IsBootstrappedAsync(cancellationToken).ConfigureAwait(false))
        {
            await _bootstrapped.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Reads a snapshot of the node's state.</summary>
    /// <param name="cancellationToken">Cancels the request before it runs.</param>
    public unsafe Task<HyperDhtNodeState> GetStateAsync(CancellationToken cancellationToken = default) =>
        RunAsync(
            static (_, dht) =>
            {
                IPEndPoint? publicEndPoint = null;
                var host = stackalloc sbyte[46];
                ushort port;
                if (HyperDhtNative.hyperdht_remote_address(dht, host, &port) == 0
                    && IPAddress.TryParse(Marshal.PtrToStringUTF8((nint)host), out var address))
                {
                    publicEndPoint = new IPEndPoint(address, port);
                }

                return new HyperDhtNodeState(
                    HyperDhtNative.hyperdht_is_online(dht) != 0,
                    HyperDhtNative.hyperdht_is_bootstrapped(dht) != 0,
                    HyperDhtNative.hyperdht_is_persistent(dht) != 0,
                    HyperDhtNative.hyperdht_is_degraded(dht) != 0,
                    HyperDhtNative.hyperdht_port(dht),
                    publicEndPoint);
            },
            cancellationToken);

    /// <summary>Reads the node's cumulative holepunch and relay counters.</summary>
    /// <param name="cancellationToken">Cancels the request before it runs.</param>
    public unsafe Task<HyperDhtNodeStatistics> GetStatisticsAsync(CancellationToken cancellationToken = default) =>
        RunAsync(
            static (_, dht) => new HyperDhtNodeStatistics(
                HyperDhtNative.hyperdht_punch_stats_consistent(dht),
                HyperDhtNative.hyperdht_punch_stats_random(dht),
                HyperDhtNative.hyperdht_punch_stats_open(dht),
                HyperDhtNative.hyperdht_relay_stats_attempts(dht),
                HyperDhtNative.hyperdht_relay_stats_successes(dht),
                HyperDhtNative.hyperdht_relay_stats_aborts(dht)),
            cancellationToken);

    /// <summary>Adds a node to the routing table (for example another bootstrap node, or a saved peer).</summary>
    /// <param name="endPoint">An IPv4 endpoint.</param>
    /// <param name="cancellationToken">Cancels the request before it runs.</param>
    /// <exception cref="HyperDhtException">The native call rejected the address.</exception>
    public unsafe Task AddNodeAsync(IPEndPoint endPoint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        if (endPoint.AddressFamily != AddressFamily.InterNetwork || endPoint.Port == 0)
        {
            throw new ArgumentException("The node must be an IPv4 address with a non-zero port.", nameof(endPoint));
        }

        var host = endPoint.Address.ToString();
        var port = (ushort)endPoint.Port;
        return RunAsync(
            (_, dht) =>
            {
                var hostPtr = Marshal.StringToCoTaskMemUTF8(host);
                try
                {
                    var rc = HyperDhtNative.hyperdht_add_node(dht, (sbyte*)hostPtr, port);
                    return rc == 0 ? true : throw HyperDhtException.Create("hyperdht_add_node", HyperDhtErrorDomain.Call, rc);
                }
                finally
                {
                    Marshal.FreeCoTaskMem(hostPtr);
                }
            },
            cancellationToken);
    }

    /// <summary>Connects to the peer listening under <paramref name="remotePublicKey"/> and opens an encrypted stream.</summary>
    /// <param name="remotePublicKey">The 32-byte public key of the server.</param>
    /// <param name="options">Optional connect options.</param>
    /// <param name="cancellationToken">
    /// Abandons the attempt. The native connect cannot be cancelled; a connection that completes later is aborted.
    /// </param>
    /// <returns>An open stream.</returns>
    /// <exception cref="HyperDhtException">The connect failed (for example peer not found or holepunch failed).</exception>
    /// <exception cref="IOException">The stream closed during the encrypted-stream handshake.</exception>
    public async Task<HyperDhtStream> ConnectAsync(ReadOnlyMemory<byte> remotePublicKey, HyperDhtConnectOptions? options = null, CancellationToken cancellationToken = default)
    {
        RequireKey(remotePublicKey.Span, nameof(remotePublicKey));
        options?.Validate();
        var key = remotePublicKey.ToArray();
        var operation = await StartConnectAsync(key, options, cancellationToken).ConfigureAwait(false);

        StreamCore core;
        try
        {
            core = await operation.Result.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (!operation.Result.TrySetCanceled(cancellationToken) && operation.Result.Task.IsCompletedSuccessfully)
            {
                await operation.Result.Task.Result.AbortAsync().ConfigureAwait(false);
            }

            throw;
        }

        try
        {
            await core.Opened.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await core.AbortAsync().ConfigureAwait(false);
            throw;
        }

        HyperDhtLog.StreamOpened(Logger, HyperDhtLog.KeyPrefix(core.RemotePublicKey), core.RemoteEndPoint?.ToString(), core.IsInitiator);
        return new HyperDhtStream(core);
    }

    /// <summary>Starts a server under <paramref name="keyPair"/>, announces it and waits until it is listening.</summary>
    /// <param name="keyPair">The server key pair. Its secret is copied into native memory only during the call.</param>
    /// <param name="options">Optional server options.</param>
    /// <param name="cancellationToken">Cancels the start; a partly started server is closed.</param>
    /// <exception cref="HyperDhtException">The native server could not start.</exception>
    public async Task<HyperDhtServer> ListenAsync(HyperDhtKeyPair keyPair, HyperDhtServerOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        options ??= new HyperDhtServerOptions();
        options.Validate();
        var core = await StartServerAsync(keyPair, options, cancellationToken).ConfigureAwait(false);
        var server = new HyperDhtServer(core);
        try
        {
            await core.Listening.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await server.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        HyperDhtLog.Listening(Logger, HyperDhtLog.KeyPrefix(core.PublicKey));
        return server;
    }

    /// <summary>
    /// Starts a blind-relay node under <paramref name="keyPair"/>: it announces the key, accepts connections from peers
    /// that name it as their relay and pairs them. Waits until it is listening.
    /// </summary>
    /// <param name="keyPair">The relay key pair. Its secret is copied into native memory only during the call.</param>
    /// <param name="options">Relay limits, or <see langword="null"/> for the defaults.</param>
    /// <param name="cancellationToken">Cancels the start; a partly started relay is closed.</param>
    /// <exception cref="HyperDhtException">The native relay could not start.</exception>
    public async Task<HyperDhtRelay> StartRelayAsync(HyperDhtKeyPair keyPair, HyperDhtRelayOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        var nativeOptions = (options ?? new HyperDhtRelayOptions()).ToNative();
        var core = await StartRelayCoreAsync(keyPair, nativeOptions, cancellationToken).ConfigureAwait(false);
        var relay = new HyperDhtRelay(core);
        try
        {
            await core.Listening.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await relay.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        HyperDhtLog.RelayListening(Logger, HyperDhtLog.KeyPrefix(core.PublicKey));
        return relay;
    }

    /// <summary>Finds the announcement of the peer with <paramref name="publicKey"/> (the record a server publishes).</summary>
    /// <param name="publicKey">The 32-byte public key.</param>
    /// <param name="cancellationToken">Cancels the native query.</param>
    /// <returns>Replies from the DHT nodes that hold the record; empty when not found.</returns>
    /// <exception cref="HyperDhtException">The query failed (for example too few nodes responded).</exception>
    public Task<IReadOnlyList<HyperDhtPeerReply>> FindPeerAsync(ReadOnlyMemory<byte> publicKey, CancellationToken cancellationToken = default) =>
        PeerQueryAsync(publicKey, "find_peer", isLookup: false, cancellationToken);

    /// <summary>Lists the peers announced under a 32-byte <paramref name="topic"/>.</summary>
    /// <param name="topic">The 32-byte topic (see <see cref="Hash"/>).</param>
    /// <param name="cancellationToken">Cancels the native query.</param>
    /// <returns>One entry per responding DHT node; deduplicate peers by public key.</returns>
    /// <exception cref="HyperDhtException">The query failed.</exception>
    public Task<IReadOnlyList<HyperDhtPeerReply>> LookupAsync(ReadOnlyMemory<byte> topic, CancellationToken cancellationToken = default) =>
        PeerQueryAsync(topic, "lookup", isLookup: true, cancellationToken);

    /// <summary>Announces <paramref name="keyPair"/> under a 32-byte <paramref name="topic"/>, without relay addresses.</summary>
    /// <param name="topic">The 32-byte topic.</param>
    /// <param name="keyPair">The key pair that signs the announcement.</param>
    /// <param name="cancellationToken">Abandons the wait (no native cancel).</param>
    /// <exception cref="HyperDhtException">The announce failed (for example no commit succeeded).</exception>
    public unsafe Task AnnounceAsync(ReadOnlyMemory<byte> topic, HyperDhtKeyPair keyPair, CancellationToken cancellationToken = default)
    {
        RequireKey(topic.Span, nameof(topic));
        ArgumentNullException.ThrowIfNull(keyPair);
        var target = topic.ToArray();
        return CompletionAsync(
            "announce",
            (operation, dht) => WithKeyPair(keyPair, kp =>
            {
                fixed (byte* targetPtr = target)
                {
                    return HyperDhtNative.hyperdht_announce(dht, targetPtr, kp, null, 0, 0, &CompletionOperation.OnDone, operation.UserData);
                }
            }),
            cancellationToken);
    }

    /// <summary>Withdraws an announcement of <paramref name="keyPair"/> from a 32-byte <paramref name="topic"/>.</summary>
    /// <param name="topic">The 32-byte topic.</param>
    /// <param name="keyPair">The key pair that announced.</param>
    /// <param name="cancellationToken">Abandons the wait (no native cancel).</param>
    /// <exception cref="HyperDhtException">The withdrawal failed.</exception>
    public unsafe Task UnannounceAsync(ReadOnlyMemory<byte> topic, HyperDhtKeyPair keyPair, CancellationToken cancellationToken = default)
    {
        RequireKey(topic.Span, nameof(topic));
        ArgumentNullException.ThrowIfNull(keyPair);
        var target = topic.ToArray();
        return CompletionAsync(
            "unannounce",
            (operation, dht) => WithKeyPair(keyPair, kp =>
            {
                fixed (byte* targetPtr = target)
                {
                    return HyperDhtNative.hyperdht_unannounce_target(dht, targetPtr, kp, &CompletionOperation.OnDone, operation.UserData);
                }
            }),
            cancellationToken);
    }

    /// <summary>Stores an immutable value; its address is <see cref="Hash"/> of the value.</summary>
    /// <param name="value">The value (at most about 1000 bytes in the DHT protocol).</param>
    /// <param name="cancellationToken">Abandons the wait (no native cancel).</param>
    /// <returns>The 32-byte hash under which the value is stored.</returns>
    /// <exception cref="HyperDhtException">No commit succeeded.</exception>
    public async Task<byte[]> ImmutablePutAsync(ReadOnlyMemory<byte> value, CancellationToken cancellationToken = default)
    {
        var data = value.ToArray();
        await StartImmutablePutAsync(data, cancellationToken).ConfigureAwait(false);
        return Hash(data);
    }

    private unsafe Task StartImmutablePutAsync(byte[] data, CancellationToken cancellationToken) =>
        CompletionAsync(
            "immutable_put",
            (operation, dht) =>
            {
                fixed (byte* dataPtr = data.Length == 0 ? s_emptyInput : data)
                {
                    return HyperDhtNative.hyperdht_immutable_put(dht, dataPtr, (nuint)data.Length, &CompletionOperation.OnDone, operation.UserData);
                }
            },
            cancellationToken);

    /// <summary>Reads an immutable value by its 32-byte hash.</summary>
    /// <param name="hash">The value's hash.</param>
    /// <param name="cancellationToken">Cancels the native query.</param>
    /// <returns>The first verified value, or <see langword="null"/> when not found.</returns>
    /// <exception cref="HyperDhtException">The query failed.</exception>
    public unsafe Task<byte[]?> ImmutableGetAsync(ReadOnlyMemory<byte> hash, CancellationToken cancellationToken = default)
    {
        RequireKey(hash.Span, nameof(hash));
        var target = hash.ToArray();
        return QueryAsync<byte[]?>(
            node => new ImmutableGetOperation(node, cancellationToken),
            (operation, dht) =>
            {
                fixed (byte* targetPtr = target)
                {
                    return HyperDhtNative.hyperdht_immutable_get_ex(dht, targetPtr, &QueryOperation.OnValueReply, &QueryOperation.OnDone, operation.UserData);
                }
            },
            cancellationToken);
    }

    /// <summary>Stores a signed mutable value under the key pair's public key.</summary>
    /// <param name="keyPair">The key pair that signs the value.</param>
    /// <param name="value">The value.</param>
    /// <param name="sequence">The sequence number; it must increase with each update.</param>
    /// <param name="cancellationToken">Abandons the wait (no native cancel).</param>
    /// <exception cref="HyperDhtException">No commit succeeded.</exception>
    public unsafe Task MutablePutAsync(HyperDhtKeyPair keyPair, ReadOnlyMemory<byte> value, ulong sequence, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        var data = value.ToArray();
        return CompletionAsync(
            "mutable_put",
            (operation, dht) => WithKeyPair(keyPair, kp =>
            {
                fixed (byte* dataPtr = data.Length == 0 ? s_emptyInput : data)
                {
                    return HyperDhtNative.hyperdht_mutable_put(dht, kp, dataPtr, (nuint)data.Length, sequence, &CompletionOperation.OnDone, operation.UserData);
                }
            }),
            cancellationToken);
    }

    /// <summary>Reads the latest signed mutable value for a public key.</summary>
    /// <param name="publicKey">The 32-byte public key.</param>
    /// <param name="minimumSequence">The lowest sequence number to accept.</param>
    /// <param name="cancellationToken">Cancels the native query.</param>
    /// <returns>The verified value with the highest sequence, or <see langword="null"/> when not found.</returns>
    /// <exception cref="HyperDhtException">The query failed.</exception>
    public unsafe Task<HyperDhtMutableValue?> MutableGetAsync(ReadOnlyMemory<byte> publicKey, ulong minimumSequence = 0, CancellationToken cancellationToken = default)
    {
        RequireKey(publicKey.Span, nameof(publicKey));
        var key = publicKey.ToArray();
        return QueryAsync<HyperDhtMutableValue?>(
            node => new MutableGetOperation(node, cancellationToken),
            (operation, dht) =>
            {
                fixed (byte* keyPtr = key)
                {
                    return HyperDhtNative.hyperdht_mutable_get_ex(dht, keyPtr, minimumSequence, &QueryOperation.OnMutableReply, &QueryOperation.OnDone, operation.UserData);
                }
            },
            cancellationToken);
    }

    /// <summary>
    /// Disposes the node. It cancels queries, aborts streams, destroys the native instance (closing servers and
    /// withdrawing announcements) and waits for the loop thread to finish. Idempotent.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeStarted, 1) != 0)
        {
            await _disposed.Task.ConfigureAwait(false);
            return;
        }

        try
        {
            await Loop.InvokeAsync(ShutdownOperationsOnLoop).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // The loop already stopped; the sweep below still fails every waiter.
        }

        Exception? fault = null;
        try
        {
            await _instance.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            fault = ex;
        }

        var reason = new ObjectDisposedException(nameof(HyperDhtNode));
        foreach (var operation in SnapshotOperations())
        {
            operation.OnLoopStopped(reason);
        }

        _bootstrapped.TrySetException(reason);
        _ = _bootstrapped.Task.Exception;
        HyperDhtLog.NodeStopped(Logger);
        if (fault is null)
        {
            _disposed.TrySetResult();
        }
        else
        {
            _disposed.TrySetException(fault);
            throw fault;
        }
    }

    internal void Track(NativeOperation operation)
    {
        lock (_operationsLock)
        {
            _operations.Add(operation);
        }
    }

    internal void Untrack(NativeOperation operation)
    {
        lock (_operationsLock)
        {
            _operations.Remove(operation);
        }
    }

    internal void RaiseEvent(HyperDhtNodeEvent nodeEvent)
    {
        if (nodeEvent == HyperDhtNodeEvent.Bootstrapped)
        {
            _bootstrapped.TrySetResult();
        }

        var handler = nodeEvent switch
        {
            HyperDhtNodeEvent.Bootstrapped => Bootstrapped,
            HyperDhtNodeEvent.NetworkChanged => NetworkChanged,
            HyperDhtNodeEvent.NetworkUpdated => NetworkUpdated,
            _ => BecamePersistent,
        };
        if (handler is null)
        {
            return;
        }

        ThreadPool.QueueUserWorkItem(
            static state =>
            {
                var (node, eventHandler) = state;
                try
                {
                    eventHandler(node, EventArgs.Empty);
                }
                catch (Exception ex)
                {
                    HyperDhtLog.CallbackFailed(node.Logger, "event handler", ex);
                }
            },
            (this, handler),
            preferLocal: false);
    }

    private static async Task<HyperDhtNode> StartAsync(HyperDhtNativeConfig config, string network, ILoggerFactory? loggerFactory, CancellationToken cancellationToken)
    {
        var logger = (ILogger?)loggerFactory?.CreateLogger<HyperDhtNode>() ?? NullLogger.Instance;
        var instance = await HyperDhtInstance.CreateAsync(config, cancellationToken).ConfigureAwait(false);
        var node = new HyperDhtNode(instance, logger);
        try
        {
            var (port, defaultKey) = await node.InitializeAsync().ConfigureAwait(false);
            node.DefaultPublicKey = defaultKey;
            HyperDhtLog.NodeStarted(logger, network, port, config.BootstrapNodes.Count);
            return node;
        }
        catch
        {
            await node.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static ulong? ToMilliseconds(TimeSpan? value) => value is { } v ? (ulong)Math.Max(1, (long)v.TotalMilliseconds) : null;

    private static void RequireKey(ReadOnlySpan<byte> key, string parameterName)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("The value must be 32 bytes.", parameterName);
        }
    }

    private static unsafe int WithKeyPair(HyperDhtKeyPair keyPair, KeyPairCall call)
    {
        hyperdht_keypair_t native = default;
        try
        {
            keyPair.CopyTo(&native);
            return call(&native);
        }
        finally
        {
            HyperDhtNative.hyperdht_keypair_zero(&native);
        }
    }

    private unsafe (ushort Port, byte[] DefaultKey) InitializeOnLoop(hyperdht_s* dht)
    {
        var events = new NodeEventsOperation(this);
        HyperDhtNative.hyperdht_on_bootstrapped(dht, &NodeEventsOperation.OnBootstrapped, events.UserData);
        HyperDhtNative.hyperdht_on_network_change(dht, &NodeEventsOperation.OnNetworkChange, events.UserData);
        HyperDhtNative.hyperdht_on_network_update(dht, &NodeEventsOperation.OnNetworkUpdate, events.UserData);
        HyperDhtNative.hyperdht_on_persistent(dht, &NodeEventsOperation.OnPersistent, events.UserData);
        if (HyperDhtNative.hyperdht_is_bootstrapped(dht) != 0)
        {
            _bootstrapped.TrySetResult();
        }

        hyperdht_keypair_t keyPair;
        HyperDhtNative.hyperdht_default_keypair(dht, &keyPair);
        var publicKey = ((ReadOnlySpan<byte>)keyPair.public_key).ToArray();
        HyperDhtNative.hyperdht_keypair_zero(&keyPair);
        return (HyperDhtNative.hyperdht_port(dht), publicKey);
    }

    private unsafe ConnectOperation StartConnect(hyperdht_s* dht, byte[] remotePublicKey, HyperDhtConnectOptions? options)
    {
        hyperdht_keypair_t keyPair = default;
        var relayKey = options?.RelayThrough?.ToArray();
        try
        {
            hyperdht_connect_opts_t nativeOptions;
            HyperDhtNative.hyperdht_connect_opts_default(&nativeOptions);
            if (options is not null)
            {
                nativeOptions.fast_open = options.FastOpen ? 1 : 0;
                nativeOptions.local_connection = options.LocalConnection ? 1 : 0;
                if (options.KeyPair is not null)
                {
                    options.KeyPair.CopyTo(&keyPair);
                    nativeOptions.keypair = &keyPair;
                }
            }

            var operation = new ConnectOperation(this);
            int rc;
            fixed (byte* key = remotePublicKey)
            fixed (byte* relay = relayKey)
            {
                if (relay is not null)
                {
                    nativeOptions.relay_through = relay;
                    nativeOptions.relay_keep_alive_ms = (ulong)(options!.RelayKeepAlive?.TotalMilliseconds ?? 0);
                }

                rc = HyperDhtNative.hyperdht_connect_ex(dht, key, &nativeOptions, &ConnectOperation.OnConnect, operation.UserData);
            }

            if (rc != 0)
            {
                operation.Release();
                throw HyperDhtException.Create("hyperdht_connect_ex", HyperDhtErrorDomain.Call, rc);
            }

            return operation;
        }
        finally
        {
            HyperDhtNative.hyperdht_keypair_zero(&keyPair);
        }
    }

    private unsafe Task<IReadOnlyList<HyperDhtPeerReply>> PeerQueryAsync(ReadOnlyMemory<byte> key, string name, bool isLookup, CancellationToken cancellationToken)
    {
        RequireKey(key.Span, isLookup ? "topic" : "publicKey");
        var target = key.ToArray();
        return QueryAsync<IReadOnlyList<HyperDhtPeerReply>>(
            node => new PeerQueryOperation(node, name, isLookup, cancellationToken),
            (operation, dht) =>
            {
                fixed (byte* targetPtr = target)
                {
                    return isLookup
                        ? HyperDhtNative.hyperdht_lookup_ex(dht, targetPtr, &QueryOperation.OnPeerReply, &QueryOperation.OnDone, operation.UserData)
                        : HyperDhtNative.hyperdht_find_peer_ex(dht, targetPtr, &QueryOperation.OnPeerReply, &QueryOperation.OnDone, operation.UserData);
                }
            },
            cancellationToken);
    }

    private async Task<T> QueryAsync<T>(Func<HyperDhtNode, QueryOperation<T>> create, QueryStart start, CancellationToken cancellationToken)
    {
        var operation = await StartQueryAsync(create, start, cancellationToken).ConfigureAwait(false);
        using var registration = cancellationToken.Register(static state => ((QueryOperation)state!).Node.RequestCancel((QueryOperation)state!), operation);
        return await operation.Result.Task.ConfigureAwait(false);
    }

    private async Task CompletionAsync(string name, CompletionStart start, CancellationToken cancellationToken)
    {
        var operation = await StartCompletionAsync(name, start, cancellationToken).ConfigureAwait(false);
        await operation.Result.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private unsafe Task<QueryOperation<T>> StartQueryAsync<T>(Func<HyperDhtNode, QueryOperation<T>> create, QueryStart start, CancellationToken cancellationToken) =>
        RunAsync(
            (node, dht) =>
            {
                var op = create(node);
                op.Attach(start(op, dht));
                return op;
            },
            cancellationToken);

    private unsafe Task<CompletionOperation> StartCompletionAsync(string name, CompletionStart start, CancellationToken cancellationToken) =>
        RunAsync(
            (node, dht) =>
            {
                var op = new CompletionOperation(node, name);
                var rc = start(op, dht);
                if (rc != 0)
                {
                    op.Release();
                    throw HyperDhtException.Create(name, HyperDhtErrorDomain.Call, rc);
                }

                return op;
            },
            cancellationToken);

    private unsafe Task<bool> IsBootstrappedAsync(CancellationToken cancellationToken) =>
        RunAsync(static (_, dht) => HyperDhtNative.hyperdht_is_bootstrapped(dht) != 0, cancellationToken);

    private unsafe Task<(ushort Port, byte[] DefaultKey)> InitializeAsync() =>
        RunAsync(static (node, dht) => node.InitializeOnLoop(dht), CancellationToken.None);

    private unsafe Task<ConnectOperation> StartConnectAsync(byte[] remotePublicKey, HyperDhtConnectOptions? options, CancellationToken cancellationToken) =>
        RunAsync((node, dht) => node.StartConnect(dht, remotePublicKey, options), cancellationToken);

    private unsafe Task<ServerCore> StartServerAsync(HyperDhtKeyPair keyPair, HyperDhtServerOptions options, CancellationToken cancellationToken) =>
        RunAsync((node, dht) => ServerCore.Start(node, dht, keyPair, options), cancellationToken);

    private unsafe Task<RelayCore> StartRelayCoreAsync(HyperDhtKeyPair keyPair, hyperdht_relay_opts_t options, CancellationToken cancellationToken) =>
        RunAsync((node, dht) => RelayCore.Start(node, dht, keyPair, options), cancellationToken);

    private void RequestCancel(QueryOperation operation)
    {
        _ = CancelAsync();

        async Task CancelAsync()
        {
            try
            {
                await Loop.InvokeAsync(operation.CancelOnLoop).ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                // Node teardown cancels every query.
            }
        }
    }

    private unsafe Task<T> RunAsync<T>(NodeWork<T> work, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposeStarted) != 0, this);
        try
        {
            return _instance.RunAsync(dht => work(this, dht), cancellationToken);
        }
        catch (ObjectDisposedException)
        {
            throw new ObjectDisposedException(nameof(HyperDhtNode));
        }
    }

    private void ShutdownOperationsOnLoop()
    {
        foreach (var operation in SnapshotOperations())
        {
            try
            {
                operation.OnNodeShutdown();
            }
            catch (Exception ex)
            {
                HyperDhtLog.CallbackFailed(Logger, "shutdown", ex);
            }
        }
    }

    private NativeOperation[] SnapshotOperations()
    {
        lock (_operationsLock)
        {
            return [.. _operations];
        }
    }

    private unsafe delegate T NodeWork<T>(HyperDhtNode node, hyperdht_s* dht);

    private unsafe delegate int KeyPairCall(hyperdht_keypair_t* keyPair);

    private unsafe delegate hyperdht_query_s* QueryStart(QueryOperation operation, hyperdht_s* dht);

    private unsafe delegate int CompletionStart(CompletionOperation operation, hyperdht_s* dht);
}
