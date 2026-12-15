using System.Collections.Concurrent;

using IT.Network.Swarm;

namespace IT.Network.TestHarness.Tests;

public sealed class SwarmSessionTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task InvalidSwarmInputFailsWithoutStartingAnything()
    {
        await using var node = new RawNodeSession();
        await using var swarm = new SwarmSession(node);
        using var identity = new IdentitySession();
        identity.Generate();

        Assert.Throws<InvalidOperationException>(() => swarm.Start(identity.CopyKey()));
        Assert.False(swarm.IsRunning);
        await Assert.ThrowsAsync<InvalidOperationException>(() => swarm.JoinAsync(SwarmTopicKind.PublicName, "x", SwarmJoinMode.Both, Ct));
        Assert.Throws<FormatException>(() => SwarmSession.ParseTopic(SwarmTopicKind.PublicName, " "));
        Assert.Throws<FormatException>(() => SwarmSession.ParseTopic(SwarmTopicKind.PrivateSecret, "not hex"));
        Assert.Throws<ArgumentException>(() => SwarmSession.ParseTopic(SwarmTopicKind.PrivateSecret, new string('a', 62)));
        Assert.Equal(64, SwarmSession.GenerateSecretHex().Length);
        Assert.NotEqual(SwarmSession.GenerateSecretHex(), SwarmSession.GenerateSecretHex());
    }

    [Fact]
    public async Task PrivateTopicSwarmsAdmitPostQuantumPeersAndStopWithTheNode()
    {
        RawNodeSessionTests.RequireNativeOrSkip();
        var logs = new ConcurrentQueue<string>();
        var port = RawNodeSessionTests.FreeLoopbackPort();
        using var identityA = new IdentitySession();
        using var identityB = new IdentitySession();
        identityA.Generate();
        identityB.Generate();
        await using var nodeA = new RawNodeSession();
        await using var nodeB = new RawNodeSession();
        await using var swarmA = new SwarmSession(nodeA);
        await using var swarmB = new SwarmSession(nodeB);
        swarmA.Log += logs.Enqueue;
        swarmB.Log += logs.Enqueue;
        await nodeA.StartAsync(HarnessNetwork.Local, string.Empty, (ushort)port, Ct).WaitAsync(Timeout, Ct);
        await nodeB.StartAsync(HarnessNetwork.Private, $"127.0.0.1:{port}", 0, Ct).WaitAsync(Timeout, Ct);
        swarmA.Start(identityA.CopyKey());
        swarmB.Start(identityB.CopyKey());

        var secret = SwarmSession.GenerateSecretHex();
        await swarmA.JoinAsync(SwarmTopicKind.PrivateSecret, secret, SwarmJoinMode.Server, Ct).WaitAsync(Timeout, Ct);
        await swarmB.JoinAsync(SwarmTopicKind.PrivateSecret, secret, SwarmJoinMode.Both, Ct).WaitAsync(Timeout, Ct);

        var ab = await RawNodeSessionTests.WaitForAsync(() => swarmA.Peers.SingleOrDefault());
        var ba = await RawNodeSessionTests.WaitForAsync(() => swarmB.Peers.SingleOrDefault());
        Assert.Equal(identityB.PeerId, ab.PeerId);
        Assert.Equal(identityA.PeerId, ba.PeerId);
        Assert.StartsWith("[PQC]", new SwarmPeerItem(ba).ToString(), StringComparison.Ordinal);
        Assert.Contains("SecP384r1MLKEM1024", SwarmSession.Describe(ba), StringComparison.Ordinal);
        Assert.Contains("mldsa87", SwarmSession.Describe(ba), StringComparison.Ordinal);
        Assert.Single(swarmA.Topics);

        // Both directions use the multiplexed chat channel; transfers use flow-controlled stream channels.
        await swarmB.SendAsync(ba, "hello swarm", Ct).WaitAsync(Timeout, Ct);
        await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains("received: hello swarm", StringComparison.Ordinal)));
        await swarmA.SendAsync(ab, "hello back", Ct).WaitAsync(Timeout, Ct);
        await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains("received: hello back", StringComparison.Ordinal)));
        var digest = await swarmB.SendTransferAsync(ba, 3 * 1024 * 1024, Ct).WaitAsync(Timeout, Ct);
        await RawNodeSessionTests.WaitForAsync(() => logs.FirstOrDefault(l => l.Contains($"transfer received: 3145728 bytes, sha256 {digest}", StringComparison.Ordinal)));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => swarmB.SendTransferAsync(ba, SwarmSession.MaxTransferBytes + 1, Ct));

        await nodeA.StopAsync().WaitAsync(Timeout, Ct);
        Assert.False(swarmA.IsRunning);
        Assert.Empty(swarmA.Peers);
        await RawNodeSessionTests.WaitForAsync(() => swarmB.Peers.Count == 0 ? swarmB : null);
        Assert.DoesNotContain(logs, l => l.Contains(secret, StringComparison.OrdinalIgnoreCase));
    }
}
