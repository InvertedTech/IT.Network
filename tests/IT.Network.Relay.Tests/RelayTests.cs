using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

using IT.HyperDHT;
using IT.HyperDHT.Native;
using IT.Identity;

using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Relay.Tests;

public sealed class RelaySettingsTests
{
    private static readonly Func<string, string?> NoEnvironment = _ => null;

    [Fact]
    public void Defaults_match_the_native_relay_limits()
    {
        Assert.True(RelaySettings.TryParse(["--bootstrap", "10.0.0.1:49737"], NoEnvironment, out var settings, out var error), error);
        Assert.Equal(RelayCommand.Run, settings!.Command);
        Assert.Equal(HyperDhtNetwork.Private, settings.Network);
        Assert.Equal([new IPEndPoint(IPAddress.Parse("10.0.0.1"), 49737)], settings.BootstrapNodes);
        Assert.Equal(RelaySettings.DefaultPort, settings.Port);
        Assert.Equal(RelaySettings.DefaultKeyFile, settings.KeyFile);
        Assert.Equal(RelaySettings.DefaultPassphraseFile, settings.PassphraseFile);
        Assert.Equal(TimeSpan.FromSeconds(60), settings.StatsInterval);
        Assert.False(settings.JsonLogs);

        var defaults = new HyperDhtRelayOptions();
        Assert.Equal(defaults.MaxSessions, settings.Limits.MaxSessions);
        Assert.Equal(defaults.MaxPairs, settings.Limits.MaxPairs);
        Assert.Equal(defaults.PairingTimeout, settings.Limits.PairingTimeout);
        Assert.Null(settings.Limits.MaxPairBytesPerSecond);
        Assert.Null(settings.Limits.MaxRelayBytesPerSecond);
    }

    [Fact]
    public void Arguments_override_environment_variables()
    {
        var environment = new Dictionary<string, string>
        {
            ["ITNET_RELAY_BOOTSTRAP"] = "10.0.0.1:1, 10.0.0.2:2",
            ["ITNET_RELAY_MAX_PAIRS"] = "7",
            ["ITNET_RELAY_MAX_PAIR_RATE"] = "1000",
            ["ITNET_RELAY_LOG_FORMAT"] = "json",
            ["ITNET_RELAY_PORT"] = "1234",
        };
        Assert.True(RelaySettings.TryParse(["--max-pairs", "9", "--idle-timeout", "5", "--max-relay-rate", "5000", "--port", "0"],
            k => environment.GetValueOrDefault(k), out var settings, out var error), error);
        Assert.Equal(2, settings!.BootstrapNodes.Count);
        Assert.Equal(9, settings.Limits.MaxPairs);
        Assert.Equal(1000, settings.Limits.MaxPairBytesPerSecond);
        Assert.Equal(5000, settings.Limits.MaxRelayBytesPerSecond);
        Assert.Equal(TimeSpan.FromSeconds(5), settings.Limits.IdleTimeout);
        Assert.Equal(0, settings.Port);
        Assert.True(settings.JsonLogs);
    }

    [Theory]
    [InlineData("")] // a private network without bootstrap nodes is isolated
    [InlineData("--network public --bootstrap 10.0.0.1:1")]
    [InlineData("--network mainnet")]
    [InlineData("--bootstrap relay.example:1")] // no name resolution
    [InlineData("--bootstrap 0.0.0.0:1")]
    [InlineData("--bootstrap 10.0.0.1:0")]
    [InlineData("--bootstrap 10.0.0.1:1 --max-pairs 0")]
    [InlineData("--bootstrap 10.0.0.1:1 --idle-timeout -1")]
    [InlineData("--bootstrap 10.0.0.1:1 --max-pair-rate 0")]
    [InlineData("--bootstrap 10.0.0.1:1 --port 65536")]
    [InlineData("--bootstrap 10.0.0.1:1 --bind ::1")]
    [InlineData("--bootstrap 10.0.0.1:1 --log-format xml")]
    [InlineData("--bootstrap 10.0.0.1:1 --unknown x")]
    [InlineData("--bootstrap")]
    [InlineData("--init-key --healthcheck")]
    public void Invalid_settings_are_reported_not_thrown(string arguments)
    {
        Assert.False(RelaySettings.TryParse(arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries), NoEnvironment, out var settings, out var error));
        Assert.Null(settings);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void Key_commands_need_no_network_settings()
    {
        Assert.True(RelaySettings.TryParse(["--init-key", "--key-file", "k"], NoEnvironment, out var settings, out var error), error);
        Assert.Equal(RelayCommand.InitKey, settings!.Command);
        Assert.Equal("k", settings.KeyFile);
        Assert.True(RelaySettings.TryParse(["--healthcheck"], NoEnvironment, out settings, out error), error);
        Assert.Equal(RelayCommand.HealthCheck, settings!.Command);
    }
}

public sealed class RelayKeyStoreTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("itnet-relay-").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Created_key_reloads_with_the_same_public_key_and_is_never_overwritten()
    {
        RequireNativeOrSkip();
        var keyFile = Path.Combine(_directory, "relay.key");
        var passphrase = Passphrase("correct horse battery staple\n");
        byte[] publicKey;
        using (var created = await RelayKeyStore.CreateAsync(keyFile, passphrase, Ct))
        {
            publicKey = created.PublicKey.ToArray();
        }

        using (var loaded = await RelayKeyStore.LoadAsync(keyFile, passphrase, Ct))
        {
            Assert.Equal(publicKey, loaded.PublicKey.ToArray());
        }

        // The seed is sealed, not stored in the clear.
        var contents = await File.ReadAllBytesAsync(keyFile, Ct);
        Assert.StartsWith("ITNETKEY", Encoding.ASCII.GetString(contents, 0, 8), StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(keyFile));
        }

        await Assert.ThrowsAsync<IOException>(() => RelayKeyStore.CreateAsync(keyFile, passphrase, Ct));
        using var again = await RelayKeyStore.LoadAsync(keyFile, passphrase, Ct);
        Assert.Equal(publicKey, again.PublicKey.ToArray());
    }

    [Fact]
    public async Task Wrong_passphrase_or_tampered_file_is_rejected()
    {
        RequireNativeOrSkip();
        var keyFile = Path.Combine(_directory, "relay.key");
        using (await RelayKeyStore.CreateAsync(keyFile, Passphrase("0123456789abcdef"), Ct))
        {
        }

        var wrong = await Assert.ThrowsAsync<KeyFileException>(() => RelayKeyStore.LoadAsync(keyFile, Passphrase("0123456789abcdeX"), Ct));
        Assert.Equal(KeyFileError.AuthenticationFailed, wrong.Error);

        var bytes = await File.ReadAllBytesAsync(keyFile, Ct);
        bytes[^1] ^= 1;
        await File.WriteAllBytesAsync(keyFile, bytes, Ct);
        await Assert.ThrowsAsync<KeyFileException>(() => RelayKeyStore.LoadAsync(keyFile, Passphrase("0123456789abcdef"), Ct));
    }

    [Theory]
    [InlineData("short\n")]
    [InlineData("")]
    public async Task Short_passphrases_are_refused(string passphrase)
    {
        var error = await Assert.ThrowsAsync<IOException>(() => RelayKeyStore.ReadPassphraseAsync(Passphrase(passphrase), Ct));
        Assert.DoesNotContain(passphrase.Trim().Length == 0 ? "\0" : passphrase.Trim(), error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_trailing_line_ending_is_dropped()
    {
        Assert.Equal("0123456789abcdef"u8.ToArray(), await RelayKeyStore.ReadPassphraseAsync(Passphrase("0123456789abcdef\r\n"), Ct));
        Assert.Equal("0123456789abcdef\n"u8.ToArray(), await RelayKeyStore.ReadPassphraseAsync(Passphrase("0123456789abcdef\n\n"), Ct));
    }

    [Fact]
    public async Task Missing_files_are_reported()
    {
        await Assert.ThrowsAsync<IOException>(() => RelayKeyStore.LoadAsync(Path.Combine(_directory, "none.key"), Path.Combine(_directory, "none"), Ct));
        await Assert.ThrowsAnyAsync<IOException>(() => RelayKeyStore.LoadAsync(Path.Combine(_directory, "none.key"), Passphrase("0123456789abcdef"), Ct));
    }

    internal static void RequireNativeOrSkip()
    {
        // HyperDhtKeyPair derives keys through libsodium in the native asset.
        var load = HyperDhtNativeLibrary.TryLoad();
        if (!load.IsLoaded && !string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_NATIVE"), "1", StringComparison.Ordinal))
        {
            Assert.Skip($"Native asset unavailable for {load.RuntimeIdentifier}: {load.FailureReason}");
        }

        HyperDhtNativeLibrary.EnsureLoaded();
    }

    private string Passphrase(string text)
    {
        var path = Path.Combine(_directory, $"pass-{Guid.NewGuid():N}");
        File.WriteAllText(path, text);
        return path;
    }
}

public sealed class RelayServiceTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Service_relays_peers_writes_heartbeat_and_stops_cleanly()
    {
        RelayKeyStoreTests.RequireNativeOrSkip();
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
        {
            Assert.Skip("Native tests cover Linux and Windows only.");
        }

        var bootstrapEndPoint = new IPEndPoint(IPAddress.Loopback, FreeLoopbackPort());
        await using var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(bootstrapEndPoint, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        var healthFile = Path.Combine(Path.GetTempPath(), $"itnet-relay-{Guid.NewGuid():N}.health");
        Assert.True(RelaySettings.TryParse(
            ["--bootstrap", bootstrapEndPoint.ToString(), "--bind", "127.0.0.1", "--port", "0", "--health-file", healthFile, "--max-pairs-per-key", "4"],
            _ => null, out var settings, out var error), error);

        using var relayKey = HyperDhtKeyPair.Generate();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var started = new TaskCompletionSource<HyperDhtRelay>(TaskCreationOptions.RunContinuationsAsynchronously);
        var service = RelayService.RunAsync(settings!, relayKey, NullLoggerFactory.Instance, stop.Token,
            (_, relay) => started.TrySetResult(relay), heartbeatInterval: TimeSpan.FromMilliseconds(200));
        var relay = await started.Task.WaitAsync(Timeout, Ct);
        Assert.Equal(relayKey.PublicKey.ToArray(), relay.PublicKey.ToArray());

        await using (var serverNode = await CreateNodeAsync(bootstrapEndPoint))
        await using (var clientNode = await CreateNodeAsync(bootstrapEndPoint))
        {
            using var serverKey = HyperDhtKeyPair.Generate();
            await using var server = await serverNode.ListenAsync(serverKey,
                new HyperDhtServerOptions { Holepunch = false, RelayThrough = relayKey.PublicKey.ToArray() }, Ct).WaitAsync(Timeout, Ct);
            var accept = server.AcceptAsync(Ct).AsTask();
            await using var client = await clientNode.ConnectAsync(serverKey.PublicKey,
                new HyperDhtConnectOptions { RelayThrough = relayKey.PublicKey.ToArray(), FastOpen = false, LocalConnection = false }, Ct).WaitAsync(Timeout, Ct);
            await using var accepted = await accept.WaitAsync(Timeout, Ct);

            var payload = RandomNumberGenerator.GetBytes(64 * 1024);
            await client.WriteAsync(payload, Ct);
            await client.FlushAsync(Ct);
            var received = new byte[payload.Length];
            await accepted.ReadExactlyAsync(received, Ct).AsTask().WaitAsync(Timeout, Ct);
            Assert.Equal(payload, received);
            Assert.Equal(1, (await clientNode.GetStatisticsAsync(Ct)).RelaySuccesses);

            // The heartbeat carries the relay counters, so a container health probe sees real relay activity.
            var heartbeat = string.Empty;
            for (var i = 0; i < 100 && !heartbeat.Contains("pairsTotal=1", StringComparison.Ordinal); i++)
            {
                await Task.Delay(100, Ct);
                heartbeat = File.Exists(healthFile) ? await File.ReadAllTextAsync(healthFile, Ct) : string.Empty;
            }

            Assert.Contains("pairsTotal=1", heartbeat, StringComparison.Ordinal);
            Assert.Contains("activePairs=1", heartbeat, StringComparison.Ordinal);
            Assert.True(Heartbeat.IsFresh(healthFile, RelayService.HeartbeatMaxAge));
        }

        await stop.CancelAsync();
        await service.WaitAsync(Timeout, Ct);
        await relay.Completion.WaitAsync(Timeout, Ct);
        Assert.False(File.Exists(healthFile));
        Assert.False(Heartbeat.IsFresh(healthFile, RelayService.HeartbeatMaxAge));
    }

    private static async Task<HyperDhtNode> CreateNodeAsync(IPEndPoint bootstrap)
    {
        var options = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
        options.BootstrapNodes.Add(bootstrap);
        var node = await HyperDhtNode.CreateAsync(options, cancellationToken: Ct).WaitAsync(Timeout, Ct);
        await node.WaitForBootstrappedAsync(Ct).WaitAsync(Timeout, Ct);
        return node;
    }

    private static int FreeLoopbackPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }
}
