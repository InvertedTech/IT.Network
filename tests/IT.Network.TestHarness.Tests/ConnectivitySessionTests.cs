using System.Collections.Concurrent;

using IT.Network.Connectivity;
using IT.Network.Multiplexing;

namespace IT.Network.TestHarness.Tests;

public sealed class ConnectivitySessionTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Short timeouts and upgrade backoff so a loopback run shows relay selection, the upgrade and the migration quickly.
    private static readonly AdaptiveConnectionOptions FastOptions = new()
    {
        DirectConnectTimeout = TimeSpan.FromSeconds(3),
        RelayConnectTimeout = TimeSpan.FromSeconds(8),
        InitialUpgradeDelay = TimeSpan.FromMilliseconds(200),
        MaxUpgradeDelay = TimeSpan.FromMilliseconds(400),
        PathCheckInterval = TimeSpan.FromMilliseconds(100),
        ConfigureConnect = o => o.FastOpen = false,
    };

    [Fact]
    public async Task InvalidAdaptiveInputFailsWithoutStartingAnything()
    {
        await using var node = new RawNodeSession();
        await using var adaptive = new ConnectivitySession(node);
        using var identity = new IdentitySession();
        identity.Generate();

        await Assert.ThrowsAsync<InvalidOperationException>(() => adaptive.StartAsync(identity.CopyKey(), true, Ct));
        Assert.False(adaptive.IsRunning);
        await Assert.ThrowsAsync<InvalidOperationException>(() => adaptive.ConnectAsync(new string('a', 64), identity.PeerId!.ToString()!, "", false, true, Ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => adaptive.StartRelayAsync(false, Ct));
        Assert.Empty(ConnectivitySession.ParseRelays(" "));
        Assert.Equal(2, ConnectivitySession.ParseRelays($"{new string('a', 64)}, {new string('b', 64)}").Count);
        Assert.Throws<FormatException>(() => ConnectivitySession.ParseRelays("zz"));
        Assert.Throws<FormatException>(() => ConnectivitySession.ParseRelays(new string('a', 62)));
        Assert.Equal("path Relayed via dedicated relay #1", ConnectivitySession.DescribePath(ConnectionPath.Relayed, RelayKind.Dedicated, 1));
        Assert.Equal("path Relayed (chosen by the responder)", ConnectivitySession.DescribePath(ConnectionPath.Relayed, RelayKind.None, -1));
    }

    [Fact]
    public async Task RelaySelectionDirectUpgradeAndMigrationAreShownForAPostQuantumSession()
    {
        RawNodeSessionTests.RequireNativeOrSkip();
        var logs = new ConcurrentQueue<string>();
        var port = RawNodeSessionTests.FreeLoopbackPort();
        using var identityB = new IdentitySession();
        using var identityC = new IdentitySession();
        identityB.Generate();
        identityC.Generate();
        await using var nodeA = new RawNodeSession();
        await using var nodeB = new RawNodeSession();
        await using var nodeC = new RawNodeSession();
        await using var relayHost = new ConnectivitySession(nodeA, FastOptions);
        await using var server = new ConnectivitySession(nodeB, FastOptions);
        await using var client = new ConnectivitySession(nodeC, FastOptions) { AllowLocalDirect = false };
        relayHost.Log += logs.Enqueue;
        server.Log += logs.Enqueue;
        client.Log += logs.Enqueue;
        await nodeA.StartAsync(HarnessNetwork.Local, string.Empty, (ushort)port, Ct).WaitAsync(Timeout, Ct);
        await nodeB.StartAsync(HarnessNetwork.Private, $"127.0.0.1:{port}", 0, Ct).WaitAsync(Timeout, Ct);
        await nodeC.StartAsync(HarnessNetwork.Private, $"127.0.0.1:{port}", 0, Ct).WaitAsync(Timeout, Ct);

        await relayHost.StartRelayAsync(false, Ct).WaitAsync(Timeout, Ct);
        var relayKey = Assert.IsType<string>(relayHost.RelayKey);
        await server.StartAsync(identityB.CopyKey(), holepunch: false, Ct).WaitAsync(Timeout, Ct);
        await client.StartAsync(identityC.CopyKey(), holepunch: true, Ct).WaitAsync(Timeout, Ct);

        // Without a local or holepunched path the connector falls back to the dedicated relay.
        var peer = await client.ConnectAsync(server.ListenKey!, identityB.PeerId!.ToString()!, relayKey, false, true, Ct).WaitAsync(Timeout, Ct);
        Assert.Equal("path Relayed via dedicated relay #0", peer.PathText);
        Assert.StartsWith("[PQC]", peer.ToString(), StringComparison.Ordinal);
        Assert.Contains("SecP384r1MLKEM1024", peer.ToString(), StringComparison.Ordinal);
        Assert.Contains(logs, l => l.Contains("relay selection: path Relayed via dedicated relay #0", StringComparison.Ordinal));
        var accepted = await RawNodeSessionTests.WaitForAsync(() => server.Peers.SingleOrDefault());
        Assert.Equal(identityC.PeerId, accepted.PeerId);
        await RawNodeSessionTests.WaitForAsync(() => accepted.IncomingPath == "path Relayed" ? accepted : null);

        await ConnectivitySession.SendAsync(peer, "over the relay", Ct).WaitAsync(Timeout, Ct);
        await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains("received: over the relay", StringComparison.Ordinal)));
        await ConnectivitySession.SendAsync(accepted, "relayed reply", Ct).WaitAsync(Timeout, Ct);
        await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains("received: relayed reply", StringComparison.Ordinal)));
        var stats = await relayHost.GetRelayStatisticsAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.True(stats!.PairsTotal >= 1);

        // Allowing the local path lets the background upgrade find it, and the session migrates to it.
        client.AllowLocalDirect = true;
        // Migration resumes with the ticket (psk_dhe_ke): a fresh hybrid key exchange authenticated by the previous session.
        await WaitForLogAsync(logs, "migrated to path Direct without losing bytes; resumed hybrid handshake, SecP384r1MLKEM1024");
        Assert.Equal("path Direct", peer.PathText);
        Assert.True(peer.Connection!.Migrations >= 1);
        Assert.Equal(ResumableSessionState.Connected, peer.Session.State);
        await ConnectivitySession.SendAsync(peer, "now direct", Ct).WaitAsync(Timeout, Ct);
        await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains("received: now direct", StringComparison.Ordinal)));
        await ConnectivitySession.SendAsync(accepted, "direct reply", Ct).WaitAsync(Timeout, Ct);
        await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains("received: direct reply", StringComparison.Ordinal)));

        // A volunteer relay is announced on the volunteer topic and found by other nodes; stopping withdraws it.
        await relayHost.StopRelayAsync().WaitAsync(Timeout, Ct);
        await relayHost.StartRelayAsync(true, Ct).WaitAsync(Timeout, Ct);
        Assert.True(relayHost.IsVolunteering);
        var volunteerKey = relayHost.RelayKey!;
        Assert.Contains(volunteerKey, await client.FindVolunteersAsync(Ct).WaitAsync(Timeout, Ct));

        await nodeB.StopAsync().WaitAsync(Timeout, Ct);
        Assert.False(server.IsRunning);
        Assert.Empty(server.Peers);
        await nodeA.StopAsync().WaitAsync(Timeout, Ct);
        Assert.Null(relayHost.RelayKey);
    }

    private static async Task WaitForLogAsync(ConcurrentQueue<string> logs, string text)
    {
        try
        {
            await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains(text, StringComparison.Ordinal)));
        }
        catch (OperationCanceledException e)
        {
            throw new InvalidOperationException($"No log contained '{text}'. Logs:\n" + string.Join("\n", logs), e);
        }
    }
}
