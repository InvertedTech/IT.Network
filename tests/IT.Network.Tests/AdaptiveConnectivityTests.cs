using System.Collections.Concurrent;
using System.Security.Cryptography;

using IT.HyperDHT;
using IT.HyperDHT.Tests;
using IT.Identity;
using IT.Network.Connectivity;
using IT.Network.Multiplexing;
using IT.Network.Security.Tls;

namespace IT.Network.Tests;

/// <summary>
/// Adaptive connectivity over an isolated loopback HyperDHT network with native blind relays. Holepunching is disabled on
/// the responder and local connections are switched off through <see cref="AdaptiveConnectionOptions.ConfigureConnect"/>,
/// so the relay is the only route until a test re-enables the direct (local) path.
/// </summary>
public sealed class AdaptiveConnectivityTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    private static CancellationToken Ct => NativeTestEnvironment.Ct;

    [Fact]
    public async Task Direct_path_is_preferred_and_carries_the_pqc_session()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var peers = await Peers.CreateAsync(relays: 1, forceRelay: false);
        await using var connection = await peers.ConnectAsync(new AdaptiveConnectionOptions { Relays = peers.RelayKeys });
        var server = await peers.Listener.AcceptAsync(Ct).WaitAsync(Timeout, Ct);
        await using var _ = server;

        Assert.Equal(ConnectionPath.Direct, connection.Path);
        Assert.Equal(-1, connection.RelayIndex);
        Assert.Equal(ConnectionPath.Direct, await peers.Listener.GetPathAsync(server, Ct));
        Assert.Contains("MLKEM1024", connection.Session.Transport!.Parameters.KeyExchangeGroup, StringComparison.Ordinal);
        await TransferAsync(connection.Session, server, 256 * 1024);
        Assert.Equal(0, (await peers.Relays[0].GetStatisticsAsync(Ct)).PairsTotal);
    }

    [Fact]
    public async Task Relay_fallback_carries_only_ciphertext_of_the_pqc_session()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var peers = await Peers.CreateAsync(relays: 1, forceRelay: true);
        var paths = new ConcurrentQueue<ConnectionPathChangedEventArgs>();
        await using var connection = await peers.ConnectAsync(peers.RelayOptions(directUpgrade: false));
        connection.PathChanged += (_, e) => paths.Enqueue(e);
        var server = await peers.Listener.AcceptAsync(Ct).WaitAsync(Timeout, Ct);
        await using var _ = server;

        Assert.Equal(ConnectionPath.Relayed, connection.Path);
        Assert.Equal(0, connection.RelayIndex);
        Assert.Equal(ConnectionPath.Relayed, await peers.Listener.GetPathAsync(server, Ct));
        Assert.Equal(peers.ServerIdentity.PeerId, connection.Session.Peer.PeerId);
        Assert.Contains("MLKEM1024", connection.Session.Transport!.Parameters.KeyExchangeGroup, StringComparison.Ordinal);

        const int length = 1024 * 1024;
        await TransferAsync(connection.Session, server, length);
        var stats = await peers.Relays[0].GetStatisticsAsync(Ct);
        Assert.Equal(1, stats.PairsTotal);
        Assert.Equal(1, stats.ActivePairs);
        Assert.True(stats.BytesRelayed >= 2L * length, $"relayed {stats.BytesRelayed} bytes");
        Assert.Equal(0, connection.UpgradeAttempts);
        Assert.Empty(paths);
    }

    [Fact]
    public async Task Direct_upgrade_migrates_a_live_transfer_byte_exact_with_a_fresh_handshake()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var peers = await Peers.CreateAsync(relays: 1, forceRelay: true);
        var migrated = new TaskCompletionSource<ConnectionPathChangedEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var connection = await peers.ConnectAsync(peers.RelayOptions(directUpgrade: true));
        connection.PathChanged += (_, e) =>
        {
            if (e.Reason == ConnectionPathChangeReason.Migrated)
            {
                migrated.TrySetResult(e);
            }
        };
        var server = await peers.Listener.AcceptAsync(Ct).WaitAsync(Timeout, Ct);
        await using var _ = server;
        Assert.Equal(ConnectionPath.Relayed, connection.Path);
        var relayed = connection.Session.Transport;

        var data = RandomNumberGenerator.GetBytes(4 * 1024 * 1024);
        var write = Task.Run(async () =>
        {
            for (var i = 0; i < data.Length; i += 16 * 1024)
            {
                await connection.Session.WriteAsync(data.AsMemory(i, 16 * 1024), Ct);
                if (i == data.Length / 4)
                {
                    // The direct path appears mid-transfer; the next background attempt finds it.
                    peers.AllowDirect = true;
                }
            }
        }, Ct);
        var received = new byte[data.Length];
        await server.ReadExactlyAsync(received, Ct).AsTask().WaitAsync(Timeout, Ct);
        await write.WaitAsync(Timeout, Ct);
        Assert.Equal(data, received);

        var change = await migrated.Task.WaitAsync(Timeout, Ct);
        Assert.Equal(ConnectionPath.Direct, change.Path);
        Assert.Equal(-1, change.RelayIndex);
        Assert.Equal(ConnectionPath.Direct, connection.Path);
        Assert.Equal(1, connection.Migrations);
        Assert.True(connection.UpgradeAttempts >= 1);
        Assert.NotSame(relayed, connection.Session.Transport);

        // The migration ran a fresh handshake resumed with the responder's single-use ticket (TLS psk_dhe_ke, hybrid group).
        Assert.True(connection.Session.Transport!.IsResumed);
        Assert.Contains("MLKEM1024", connection.Session.Transport.Parameters.KeyExchangeGroup, StringComparison.Ordinal);
        Assert.Equal(ConnectionPath.Direct, await peers.Listener.GetPathAsync(server, Ct));
        await WaitForAsync(async () => (await peers.Relays[0].GetStatisticsAsync(Ct)).ActivePairs == 0);
        await TransferAsync(connection.Session, server, 64 * 1024);
    }

    [Fact]
    public async Task Failed_direct_upgrades_back_off_and_the_relayed_session_keeps_working()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var peers = await Peers.CreateAsync(relays: 1, forceRelay: true);
        var failures = new ConcurrentQueue<DirectUpgradeFailedEventArgs>();
        var options = peers.RelayOptions(directUpgrade: true);
        await using var connection = await peers.ConnectAsync(options);
        connection.DirectUpgradeFailed += (_, e) => failures.Enqueue(e);
        var server = await peers.Listener.AcceptAsync(Ct).WaitAsync(Timeout, Ct);
        await using var _ = server;
        var relayed = connection.Session.Transport;

        await WaitForAsync(() => Task.FromResult(failures.Count >= 3));
        var attempts = failures.Take(3).ToArray();
        Assert.Equal([1, 2, 3], attempts.Select(f => f.Attempt));
        Assert.Equal([options.InitialUpgradeDelay * 2, options.MaxUpgradeDelay, options.MaxUpgradeDelay], attempts.Select(f => f.NextAttemptIn));
        Assert.All(attempts, f => Assert.Equal(nameof(IOException), f.ErrorType));
        Assert.True(connection.UpgradeFailures >= 3);
        Assert.Equal(0, connection.Migrations);
        Assert.Equal(ConnectionPath.Relayed, connection.Path);
        Assert.Same(relayed, connection.Session.Transport);
        await TransferAsync(connection.Session, server, 128 * 1024);
    }

    [Fact]
    public async Task Losing_the_relay_recovers_through_the_next_relay_without_losing_bytes()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var peers = await Peers.CreateAsync(relays: 2, forceRelay: true);
        var recovered = new TaskCompletionSource<ConnectionPathChangedEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var connection = await peers.ConnectAsync(peers.RelayOptions(directUpgrade: false));
        connection.PathChanged += (_, e) =>
        {
            if (e.Reason == ConnectionPathChangeReason.Recovered)
            {
                recovered.TrySetResult(e);
            }
        };
        var server = await peers.Listener.AcceptAsync(Ct).WaitAsync(Timeout, Ct);
        await using var _ = server;
        Assert.Equal(0, connection.RelayIndex);
        await TransferAsync(connection.Session, server, 64 * 1024);

        await peers.Relays[0].DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        var data = RandomNumberGenerator.GetBytes(512 * 1024);
        var write = Task.Run(() => connection.Session.WriteAsync(data, Ct).AsTask(), Ct);
        var received = new byte[data.Length];
        await server.ReadExactlyAsync(received, Ct).AsTask().WaitAsync(Timeout, Ct);
        await write.WaitAsync(Timeout, Ct);
        Assert.Equal(data, received);

        var change = await recovered.Task.WaitAsync(Timeout, Ct);
        Assert.Equal(ConnectionPath.Relayed, change.Path);
        Assert.Equal(1, change.RelayIndex);
        Assert.Equal(1, connection.RelayIndex);
        Assert.True(connection.Session.Recoveries >= 1);
        Assert.Equal(1, (await peers.Relays[1].GetStatisticsAsync(Ct)).PairsTotal);
    }

    [Fact]
    public async Task Volunteer_relays_are_used_only_when_opted_in_and_withdraw_on_dispose()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var peers = await Peers.CreateAsync(relays: 0, forceRelay: true, volunteers: 1);
        var volunteer = peers.Volunteers[0];
        Assert.Equal(1, volunteer.Announcements);
        var found = await VolunteerRelay.DiscoverAsync(peers.Network.Nodes[^1], 8, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        Assert.Equal(volunteer.Relay.PublicKey.ToArray(), Assert.Single(found).ToArray());
        Assert.Empty(await VolunteerRelay.DiscoverAsync(peers.Network.Nodes[^1], 8, [volunteer.Relay.PublicKey], Ct).WaitAsync(Timeout, Ct));

        // Off by default: with no dedicated relays and no direct path the connection fails.
        await Assert.ThrowsAsync<IOException>(() => peers.ConnectAsync(peers.RelayOptions(directUpgrade: false)));
        Assert.Equal(0, (await volunteer.Relay.GetStatisticsAsync(Ct)).PairsTotal);

        await using (var connection = await peers.ConnectAsync(peers.RelayOptions(directUpgrade: false) with { UseVolunteerRelays = true }))
        {
            var server = await peers.Listener.AcceptAsync(Ct).WaitAsync(Timeout, Ct);
            await using var _ = server;
            Assert.Equal(ConnectionPath.Relayed, connection.Path);
            Assert.Equal(RelayKind.Volunteer, connection.RelayKind);
            Assert.Equal(-1, connection.RelayIndex);
            Assert.Contains("MLKEM1024", connection.Session.Transport!.Parameters.KeyExchangeGroup, StringComparison.Ordinal);
            const int length = 256 * 1024;
            await TransferAsync(connection.Session, server, length);
            var stats = await volunteer.Relay.GetStatisticsAsync(Ct);
            Assert.Equal(1, stats.PairsTotal);
            Assert.True(stats.BytesRelayed >= 2L * length, $"relayed {stats.BytesRelayed} bytes");
        }

        await volunteer.DisposeAsync().AsTask().WaitAsync(Timeout, Ct);
        await WaitForAsync(async () => (await VolunteerRelay.DiscoverAsync(peers.Network.Nodes[^1], 8, cancellationToken: Ct)).Count == 0);
    }

    [Fact]
    public async Task No_path_fails_with_the_last_path_error_and_options_are_validated()
    {
        NativeTestEnvironment.RequireNativeOrSkip();
        await using var peers = await Peers.CreateAsync(relays: 0, forceRelay: true);
        var options = peers.RelayOptions(directUpgrade: false);
        var error = await Assert.ThrowsAsync<IOException>(() => peers.ConnectAsync(options));
        Assert.NotNull(error.InnerException);
        Assert.Equal(0, peers.Listener.Count);

        using var identity = IdentityKey.Generate();
        using var key = HyperDhtKeyPair.Generate();
        var provider = new TlsSecureSessionProvider();
        Assert.Throws<ArgumentException>(() => new AdaptiveConnector(peers.Network.Nodes[^1], key, provider, identity, new AdaptiveConnectionOptions { Relays = [new byte[31]] }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AdaptiveConnector(peers.Network.Nodes[^1], key, provider, identity, new AdaptiveConnectionOptions { DirectConnectTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AdaptiveConnector(peers.Network.Nodes[^1], key, provider, identity,
            new AdaptiveConnectionOptions { InitialUpgradeDelay = TimeSpan.FromMinutes(2), MaxUpgradeDelay = TimeSpan.FromMinutes(1) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new AdaptiveConnector(peers.Network.Nodes[^1], key, provider, identity, new AdaptiveConnectionOptions { MaxVolunteerRelays = 17 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => AdaptiveListener.StartAsync(peers.Network.Nodes[^1], key, provider, identity,
            new AdaptiveListenerOptions { MaxPendingHandshakes = 0 }, cancellationToken: Ct));
    }

    private static async Task TransferAsync(ResumableSession client, ResumableSession server, int length)
    {
        var up = RandomNumberGenerator.GetBytes(length);
        var down = RandomNumberGenerator.GetBytes(length);
        var write = Task.Run(async () =>
        {
            await client.WriteAsync(up, Ct);
            await server.WriteAsync(down, Ct);
        }, Ct);
        var receivedUp = new byte[length];
        var receivedDown = new byte[length];
        await server.ReadExactlyAsync(receivedUp, Ct).AsTask().WaitAsync(Timeout, Ct);
        await client.ReadExactlyAsync(receivedDown, Ct).AsTask().WaitAsync(Timeout, Ct);
        await write.WaitAsync(Timeout, Ct);
        Assert.Equal(up, receivedUp);
        Assert.Equal(down, receivedDown);
    }

    private static async Task WaitForAsync(Func<Task<bool>> condition)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (!await condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "Condition not reached in time.");
            await Task.Delay(50, Ct);
        }
    }

    private sealed class Peers : IAsyncDisposable
    {
        private readonly HyperDhtKeyPair _serverKey = HyperDhtKeyPair.Generate();
        private readonly HyperDhtKeyPair _clientKey = HyperDhtKeyPair.Generate();
        private readonly List<HyperDhtKeyPair> _relayKeys = [];
        private readonly TlsSecureSessionProvider _provider = new();
        private readonly IdentityKey _clientIdentity = IdentityKey.Generate();
        private volatile bool _allowDirect;

        private Peers(TestNetwork network) => Network = network;

        public TestNetwork Network { get; }

        public List<HyperDhtRelay> Relays { get; } = [];

        public List<VolunteerRelay> Volunteers { get; } = [];

        public IReadOnlyList<ReadOnlyMemory<byte>> RelayKeys => [.. Relays.Select(r => r.PublicKey)];

        public IdentityKey ServerIdentity { get; } = IdentityKey.Generate();

        public AdaptiveListener Listener { get; private set; } = null!;

        public bool AllowDirect
        {
            get => _allowDirect;
            set => _allowDirect = value;
        }

        public static async Task<Peers> CreateAsync(int relays, bool forceRelay, int volunteers = 0)
        {
            var network = await TestNetwork.CreateAsync(nodes: relays + volunteers + 2);
            var peers = new Peers(network) { AllowDirect = !forceRelay };
            try
            {
                for (var i = 0; i < relays; i++)
                {
                    var key = HyperDhtKeyPair.Generate();
                    peers._relayKeys.Add(key);
                    peers.Relays.Add(await network.Nodes[i].StartRelayAsync(key, cancellationToken: Ct).WaitAsync(Timeout, Ct));
                }

                for (var i = 0; i < volunteers; i++)
                {
                    var key = HyperDhtKeyPair.Generate();
                    peers._relayKeys.Add(key);
                    peers.Volunteers.Add(await VolunteerRelay.StartAsync(network.Nodes[relays + i], key, cancellationToken: Ct).WaitAsync(Timeout, Ct));
                }

                var listenerOptions = new AdaptiveListenerOptions
                {
                    // Without holepunching only a local connection (when the initiator allows it) or a relay reaches the responder.
                    Server = new HyperDhtServerOptions { Holepunch = !forceRelay },
                    Session = SessionOptions,
                };
                peers.Listener = await AdaptiveListener.StartAsync(network.Nodes[relays + volunteers], peers._serverKey, peers._provider, peers.ServerIdentity, listenerOptions,
                    cancellationToken: Ct).WaitAsync(Timeout, Ct);
                return peers;
            }
            catch
            {
                await peers.DisposeAsync();
                throw;
            }
        }

        private static ResumableSessionOptions SessionOptions { get; } = new()
        {
            RecoveryWindow = TimeSpan.FromSeconds(45),
            InitialReconnectDelay = TimeSpan.FromMilliseconds(50),
            MaxReconnectDelay = TimeSpan.FromMilliseconds(500),
        };

        public AdaptiveConnectionOptions RelayOptions(bool directUpgrade) => new()
        {
            Relays = RelayKeys,
            DirectConnectTimeout = TimeSpan.FromSeconds(3),
            RelayConnectTimeout = TimeSpan.FromSeconds(8),
            DirectUpgrade = directUpgrade,
            InitialUpgradeDelay = TimeSpan.FromMilliseconds(200),
            MaxUpgradeDelay = TimeSpan.FromMilliseconds(400),
            PathCheckInterval = TimeSpan.FromMilliseconds(100),
            ConfigureConnect = o =>
            {
                o.FastOpen = false;
                o.LocalConnection = AllowDirect;
            },
        };

        public async Task<AdaptiveConnection> ConnectAsync(AdaptiveConnectionOptions options)
        {
            var connector = new AdaptiveConnector(Network.Nodes[^1], _clientKey, _provider, _clientIdentity, options with { Session = SessionOptions });
            return await connector.ConnectAsync(_serverKey.PublicKey, ServerIdentity.PeerId, Ct).WaitAsync(Timeout, Ct);
        }

        public async ValueTask DisposeAsync()
        {
            if (Listener is not null)
            {
                await Listener.DisposeAsync().AsTask().WaitAsync(Timeout);
            }

            foreach (var volunteer in Volunteers)
            {
                await volunteer.DisposeAsync().AsTask().WaitAsync(Timeout);
            }

            foreach (var relay in Relays)
            {
                await relay.DisposeAsync().AsTask().WaitAsync(Timeout);
            }

            await Network.DisposeAsync();
            _serverKey.Dispose();
            _clientKey.Dispose();
            foreach (var key in _relayKeys)
            {
                key.Dispose();
            }

            ServerIdentity.Dispose();
            _clientIdentity.Dispose();
        }
    }
}
