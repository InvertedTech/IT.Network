using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT;

/// <summary>
/// Limits for a blind-relay node (<see cref="HyperDhtNode.StartRelayAsync"/>). The defaults match the native defaults.
/// </summary>
/// <remarks>
/// Pair requests refused by a limit are ignored, so the requesting peer's own pairing timeout fires. Rate caps are
/// enforced by measurement, not shaping: a pair whose sustained rate exceeds <see cref="MaxPairBytesPerSecond"/> (with a
/// burst allowance of four seconds at that rate) is torn down and the heavier sender's key is banned for
/// <see cref="BanDuration"/>. While the relay-wide rate exceeds <see cref="MaxRelayBytesPerSecond"/>, new pairs are refused.
/// A pair torn down by the relay is closed silently; each peer notices through its own stream timeout.
/// </remarks>
public sealed class HyperDhtRelayOptions
{
    /// <summary>Concurrent client connections. Defaults to 1024.</summary>
    public int MaxSessions { get; set; } = 1024;

    /// <summary>Concurrent client connections per client public key. Defaults to 8.</summary>
    public int MaxSessionsPerKey { get; set; } = 8;

    /// <summary>Active relayed pairs, relay-wide. Defaults to 512.</summary>
    public int MaxPairs { get; set; } = 512;

    /// <summary>Pending plus active pair links per client public key. Defaults to 16.</summary>
    public int MaxPairsPerKey { get; set; } = 16;

    /// <summary>Unmatched pair requests, relay-wide. Defaults to 1024.</summary>
    public int MaxPendingPairings { get; set; } = 1024;

    /// <summary>Lifetime of an unmatched pair request. Defaults to 15 seconds.</summary>
    public TimeSpan PairingTimeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>A pair with no traffic for this long is torn down. Defaults to 60 seconds.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>Length of a temporary ban. Defaults to 60 seconds.</summary>
    public TimeSpan BanDuration { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>Sustained bytes per second per pair, or <see langword="null"/> for unlimited (the default).</summary>
    public long? MaxPairBytesPerSecond { get; set; }

    /// <summary>Bytes per second across the relay, or <see langword="null"/> for unlimited (the default).</summary>
    public long? MaxRelayBytesPerSecond { get; set; }

    internal static void ValidateRelay(ReadOnlyMemory<byte>? relayThrough, TimeSpan? keepAlive, string name)
    {
        if (relayThrough is { } key && key.Length != HyperDhtKeyPair.PublicKeyLength)
        {
            throw new ArgumentException($"The relay public key must be {HyperDhtKeyPair.PublicKeyLength} bytes.", name);
        }

        if (keepAlive is { } interval && (interval <= TimeSpan.Zero || interval.TotalMilliseconds > uint.MaxValue))
        {
            throw new ArgumentOutOfRangeException(name, interval, "The relay keep-alive interval must be positive.");
        }
    }

    internal hyperdht_relay_opts_t ToNative()
    {
        Positive(MaxSessions, nameof(MaxSessions));
        Positive(MaxSessionsPerKey, nameof(MaxSessionsPerKey));
        Positive(MaxPairs, nameof(MaxPairs));
        Positive(MaxPairsPerKey, nameof(MaxPairsPerKey));
        Positive(MaxPendingPairings, nameof(MaxPendingPairings));
        if (MaxPairBytesPerSecond is <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxPairBytesPerSecond), MaxPairBytesPerSecond, "The rate must be positive or null.");
        }

        if (MaxRelayBytesPerSecond is <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRelayBytesPerSecond), MaxRelayBytesPerSecond, "The rate must be positive or null.");
        }

        return new hyperdht_relay_opts_t
        {
            max_sessions = (uint)MaxSessions,
            max_sessions_per_key = (uint)MaxSessionsPerKey,
            max_pairs = (uint)MaxPairs,
            max_pairs_per_key = (uint)MaxPairsPerKey,
            max_pending_pairings = (uint)MaxPendingPairings,
            pairing_timeout_ms = Milliseconds(PairingTimeout, nameof(PairingTimeout)),
            idle_timeout_ms = Milliseconds(IdleTimeout, nameof(IdleTimeout)),
            ban_duration_ms = Milliseconds(BanDuration, nameof(BanDuration)),
            max_pair_bytes_per_sec = (ulong)(MaxPairBytesPerSecond ?? 0),
            max_relay_bytes_per_sec = (ulong)(MaxRelayBytesPerSecond ?? 0),
        };

        static void Positive(int value, string name) => ArgumentOutOfRangeException.ThrowIfLessThan(value, 1, name);

        static uint Milliseconds(TimeSpan value, string name)
        {
            var ms = Math.Ceiling(value.TotalMilliseconds);
            if (ms < 1 || ms > uint.MaxValue)
            {
                throw new ArgumentOutOfRangeException(name, value, "The interval must be between 1 ms and about 49 days.");
            }

            return (uint)ms;
        }
    }
}

/// <summary>Counters of a blind-relay node. Gauges are current values; the rest count since the relay started.</summary>
/// <param name="Sessions">Gauge: connected clients.</param>
/// <param name="PendingPairings">Gauge: unmatched pair requests.</param>
/// <param name="ActivePairs">Gauge: relayed pairs.</param>
/// <param name="PairsTotal">Pairs that were matched and relayed.</param>
/// <param name="BytesRelayed">Bytes forwarded (UDX packets, both directions).</param>
/// <param name="SessionsRefused">Connections refused by limits or bans.</param>
/// <param name="PairsRefused">Pair requests refused by limits or bans.</param>
/// <param name="PairsClosedIdle">Pairs torn down by the idle timeout.</param>
/// <param name="PairsClosedRate">Pairs torn down by the per-pair rate cap.</param>
/// <param name="Bans">Bans issued.</param>
/// <param name="Saturated">Whether the relay-wide rate cap is currently exceeded (new pairs are refused).</param>
public sealed record HyperDhtRelayStatistics(
    long Sessions,
    long PendingPairings,
    long ActivePairs,
    long PairsTotal,
    long BytesRelayed,
    long SessionsRefused,
    long PairsRefused,
    long PairsClosedIdle,
    long PairsClosedRate,
    long Bans,
    bool Saturated);

/// <summary>The native side of a relay node. Native pointer access is confined to the loop thread.</summary>
internal sealed class RelayCore : NativeOperation
{
    private readonly TaskCompletionSource _listening = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private unsafe hyperdht_relay_s* _relay; // loop thread only; null once closed
    private unsafe hyperdht_server_s* _server; // loop thread only; null once closed or consumed by node teardown
    private int _pendingCloses;

    private RelayCore(HyperDhtNode node, byte[] publicKey)
        : base(node)
    {
        PublicKey = publicKey;
    }

    public byte[] PublicKey { get; }

    public Task Listening => _listening.Task;

    public Task Closed => _closed.Task;

    /// <summary>Loop thread: creates the relay and a server that hands every connection to it.</summary>
    public static unsafe RelayCore Start(HyperDhtNode node, hyperdht_s* dht, HyperDhtKeyPair keyPair, hyperdht_relay_opts_t options)
    {
        var relay = HyperDhtNative.hyperdht_relay_create(dht, &options);
        if (relay is null)
        {
            throw HyperDhtException.Create("hyperdht_relay_create", HyperDhtErrorDomain.Call, -1);
        }

        var server = HyperDhtNative.hyperdht_server_create(dht);
        if (server is null)
        {
            HyperDhtNative.hyperdht_relay_close(relay, null, null);
            throw HyperDhtException.Create("hyperdht_server_create", HyperDhtErrorDomain.Unavailable, 0);
        }

        var core = new RelayCore(node, keyPair.PublicKey.ToArray()) { _relay = relay, _server = server };
        hyperdht_keypair_t nativeKeyPair = default;
        try
        {
            keyPair.CopyTo(&nativeKeyPair);
            HyperDhtNative.hyperdht_server_set_firewall(server, &OnFirewall, core.UserData);
            HyperDhtNative.hyperdht_server_on_listening(server, &OnListening, core.UserData);
            var rc = HyperDhtNative.hyperdht_server_listen(server, &nativeKeyPair, &OnConnection, core.UserData);
            if (rc != 0)
            {
                core._relay = null;
                core._server = null;
                HyperDhtNative.hyperdht_server_close(server, null, null);
                HyperDhtNative.hyperdht_relay_close(relay, null, null);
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

    public Task<HyperDhtRelayStatistics> GetStatisticsAsync(CancellationToken cancellationToken) =>
        Node.Loop.InvokeAsync(ReadStatisticsOnLoop, cancellationToken);

    /// <summary>Drops every session and pair, stops listening and waits for the native close.</summary>
    public async Task CloseAsync()
    {
        try
        {
            await Node.Loop.InvokeAsync(CloseOnLoop).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Node teardown closes the relay and completes Closed.
        }

        await _closed.Task.ConfigureAwait(false);
    }

    public override unsafe void OnNodeShutdown()
    {
        // The relay must close before hyperdht_destroy; hyperdht_destroy closes the server itself.
        _server = null;
        var relay = _relay;
        _relay = null;
        if (relay is not null)
        {
            HyperDhtNative.hyperdht_relay_close(relay, null, null);
        }
    }

    public override void OnLoopStopped(Exception reason)
    {
        _listening.TrySetException(reason);
        _ = _listening.Task.Exception;
        _closed.TrySetResult();
        Release();
    }

    private unsafe HyperDhtRelayStatistics ReadStatisticsOnLoop()
    {
        var relay = _relay;
        ObjectDisposedException.ThrowIf(relay is null, typeof(HyperDhtRelay));
        hyperdht_relay_stats_t s;
        HyperDhtNative.hyperdht_relay_get_stats(relay, &s);
        return new HyperDhtRelayStatistics(
            (long)s.sessions,
            (long)s.pending_pairings,
            (long)s.active_pairs,
            (long)s.pairs_total,
            (long)s.bytes_relayed,
            (long)s.sessions_refused,
            (long)s.pairs_refused,
            (long)s.pairs_closed_idle,
            (long)s.pairs_closed_rate,
            (long)s.bans,
            s.saturated != 0);
    }

    private unsafe void CloseOnLoop()
    {
        var relay = _relay;
        var server = _server;
        _relay = null;
        _server = null;
        if (relay is null && server is null)
        {
            if (!IsReleased)
            {
                _closed.TrySetResult();
                Release();
            }

            return;
        }

        _pendingCloses = (relay is null ? 0 : 1) + (server is null ? 0 : 1);
        if (relay is not null)
        {
            HyperDhtNative.hyperdht_relay_close(relay, &OnPartClosed, UserData);
        }

        if (server is not null)
        {
            HyperDhtNative.hyperdht_server_close(server, &OnPartClosed, UserData);
        }
    }

    private void PartClosed()
    {
        if (--_pendingCloses > 0)
        {
            return;
        }

        _listening.TrySetException(new ObjectDisposedException("The relay is closed."));
        _ = _listening.Task.Exception;
        _closed.TrySetResult();
        Release();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnConnection(hyperdht_connection_t* connection, void* userdata)
    {
        var core = Find<RelayCore>(userdata);
        if (core?._relay is null)
        {
            return;
        }

        try
        {
            var rc = HyperDhtNative.hyperdht_relay_accept(core._relay, connection);
            if (rc != 0)
            {
                HyperDhtLog.RelaySessionRefused(core.Node.Logger, HyperDhtLog.KeyPrefix(connection->remote_public_key), rc);
            }
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(core.Node.Logger, "relay connection", ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OnFirewall(byte* remotePublicKey, sbyte* peerHost, ushort peerPort, void* userdata)
    {
        var core = Find<RelayCore>(userdata);
        if (core?._relay is null || remotePublicKey is null)
        {
            return 1;
        }

        return HyperDhtNative.hyperdht_relay_check(core._relay, remotePublicKey) == 0 ? 0 : 1;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnListening(void* userdata) => Find<RelayCore>(userdata)?._listening.TrySetResult();

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnPartClosed(void* userdata) => Find<RelayCore>(userdata)?.PartClosed();
}

/// <summary>
/// A blind-relay node: peers that name its public key in <see cref="HyperDhtConnectOptions.RelayThrough"/> or
/// <see cref="HyperDhtServerOptions.RelayThrough"/> pair through it when no direct path exists. The relay forwards
/// packets between the two peers; their encrypted stream runs end to end, so it never holds a key for the payload.
/// </summary>
/// <remarks>Disposal drops every session and relayed pair and withdraws the announcement.</remarks>
public sealed class HyperDhtRelay : IAsyncDisposable
{
    private readonly RelayCore _core;
    private int _disposed;

    internal HyperDhtRelay(RelayCore core)
    {
        _core = core;
    }

    /// <summary>The public key peers name as their relay.</summary>
    public ReadOnlyMemory<byte> PublicKey => _core.PublicKey;

    /// <summary>Completes when the relay has closed (disposal or node teardown).</summary>
    public Task Completion => _core.Closed;

    internal Task Listening => _core.Listening;

    /// <summary>Reads the relay's counters.</summary>
    /// <param name="cancellationToken">Cancels the wait for the loop thread.</param>
    /// <exception cref="ObjectDisposedException">The relay is closed.</exception>
    public Task<HyperDhtRelayStatistics> GetStatisticsAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _core.GetStatisticsAsync(cancellationToken);
    }

    /// <summary>Closes the relay and waits for the native close. Idempotent.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            await _core.CloseAsync().ConfigureAwait(false);
        }

        await _core.Closed.ConfigureAwait(false);
    }
}
