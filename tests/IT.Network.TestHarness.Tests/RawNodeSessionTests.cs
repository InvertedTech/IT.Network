using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

using IT.HyperDHT.Native;
using IT.Network.Security;

namespace IT.Network.TestHarness.Tests;

public sealed class RawNodeSessionTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("127.0.0.1:49737", 1)]
    [InlineData("10.0.0.5:1, 10.0.0.6:2;\n10.0.0.7:3", 3)]
    [InlineData("  ", 0)]
    public void ParseBootstrapAcceptsIpv4EndPoints(string text, int count) =>
        Assert.Equal(count, RawNodeSession.ParseBootstrap(text).Count);

    [Theory]
    [InlineData("example.org:49737")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.1:0")]
    [InlineData("10.1:49737")]
    [InlineData("[::1]:49737")]
    public void ParseBootstrapRejectsOtherInput(string text) =>
        Assert.Throws<FormatException>(() => RawNodeSession.ParseBootstrap(text));

    [Fact]
    public async Task LocalAndPrivateSessionsExchangeMessagesWithoutLeakingTheSeed()
    {
        RequireNativeOrSkip();
        var seedHex = new string('7', 64);
        var logs = new ConcurrentQueue<string>();
        var port = FreeLoopbackPort();

        await using var server = new RawNodeSession();
        await using var client = new RawNodeSession();
        server.Log += logs.Enqueue;
        client.Log += logs.Enqueue;

        server.ImportSeed(seedHex);
        await server.StartAsync(HarnessNetwork.Local, string.Empty, (ushort)port, Ct).WaitAsync(Timeout, Ct);
        await server.ListenAsync(Ct).WaitAsync(Timeout, Ct);
        Assert.Throws<InvalidOperationException>(server.GenerateKey);

        await client.StartAsync(HarnessNetwork.Private, $"127.0.0.1:{port}", 0, Ct).WaitAsync(Timeout, Ct);
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var outgoing = await client.ConnectAsync(server.PublicId!, Ct).WaitAsync(Timeout, Ct);
        outgoing.Received += text => received.TrySetResult(text);

        var incoming = await WaitForAsync(() => server.Connections.SingleOrDefault());
        Assert.Equal("incoming", incoming.Direction);
        Assert.Equal("outgoing", outgoing.Direction);

        await RawNodeSession.SendAsync(incoming, "hello from the harness", Ct).WaitAsync(Timeout, Ct);
        Assert.Equal("hello from the harness", await received.Task.WaitAsync(Timeout, Ct));
        Assert.Equal(22, incoming.BytesSent);
        await WaitForAsync(() => outgoing.BytesReceived == 22 ? outgoing : null);

        await outgoing.DisposeAsync();
        await WaitForAsync(() => server.Connections.Count == 0 ? server : null);

        await client.StopAsync().WaitAsync(Timeout, Ct);
        await server.StopAsync().WaitAsync(Timeout, Ct);
        Assert.False(server.IsRunning);
        Assert.DoesNotContain(logs, line => line.Contains(seedHex, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(logs, line => line.Contains("Local bootstrapper listening on 127.0.0.1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SecureListenerOnlyAdmitsAuthenticatedPostQuantumSessions()
    {
        RequireNativeOrSkip();
        var logs = new ConcurrentQueue<string>();
        var port = FreeLoopbackPort();
        using var serverIdentity = new IdentitySession();
        using var clientIdentity = new IdentitySession();
        serverIdentity.Generate();
        clientIdentity.Generate();

        await using var server = new RawNodeSession();
        await using var client = new RawNodeSession();
        server.Log += logs.Enqueue;
        client.Log += logs.Enqueue;
        server.GenerateKey();
        await server.StartAsync(HarnessNetwork.Local, string.Empty, (ushort)port, Ct).WaitAsync(Timeout, Ct);
        await server.ListenAsync(serverIdentity.CopyKey(), Ct).WaitAsync(Timeout, Ct);
        Assert.True(server.IsSecureListening);
        await client.StartAsync(HarnessNetwork.Private, $"127.0.0.1:{port}", 0, Ct).WaitAsync(Timeout, Ct);

        var wrongPeer = await Assert.ThrowsAsync<SecureSessionException>(() =>
            client.ConnectSecureAsync(server.PublicId!, clientIdentity.PeerId!.ToString(), clientIdentity.CopyKey(), Ct).WaitAsync(Timeout, Ct));
        Assert.Equal(SecureSessionError.PeerIdentityMismatch, wrongPeer.Error);

        // A raw classical client reaches the HyperDHT layer but never becomes a connection of the secure listener.
        var raw = await client.ConnectAsync(server.PublicId!, Ct).WaitAsync(Timeout, Ct);
        Assert.False(raw.IsSecure);
        Assert.StartsWith("RAW CLASSICAL", raw.Security, StringComparison.Ordinal);
        await RawNodeSession.SendAsync(raw, "plaintext hello", Ct).WaitAsync(Timeout, Ct);
        await WaitForAsync(() => logs.FirstOrDefault(l => l.Contains("secure handshake failed", StringComparison.Ordinal)));
        await WaitForAsync(() => client.Connections.Count == 0 ? client : null);
        Assert.Empty(server.Connections);

        var outgoing = await client.ConnectSecureAsync(server.PublicId!, serverIdentity.PeerId!.ToString(), clientIdentity.CopyKey(), Ct).WaitAsync(Timeout, Ct);
        var incoming = await WaitForAsync(() => server.Connections.SingleOrDefault());
        Assert.True(outgoing.IsSecure);
        Assert.True(incoming.IsSecure);
        Assert.Equal(serverIdentity.PeerId, outgoing.SecurePeerId);
        Assert.Equal(clientIdentity.PeerId, incoming.SecurePeerId);
        Assert.Contains("SecP384r1MLKEM1024", outgoing.Security, StringComparison.Ordinal);
        Assert.Contains("mldsa87", outgoing.Security, StringComparison.Ordinal);
        Assert.StartsWith("[PQC]", outgoing.ToString(), StringComparison.Ordinal);

        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        incoming.Received += text => received.TrySetResult(text);
        await outgoing.UpdateKeysAsync(Ct).WaitAsync(Timeout, Ct);
        await RawNodeSession.SendAsync(outgoing, "post-quantum hello", Ct).WaitAsync(Timeout, Ct);
        Assert.Equal("post-quantum hello", await received.Task.WaitAsync(Timeout, Ct));
        Assert.True(outgoing.KeyUpdatesSent >= 1);
        Assert.True(incoming.KeyUpdatesReceived >= 1);
        Assert.Contains(logs, l => l.Contains("rekey: symmetric key updates", StringComparison.Ordinal));
        await Assert.ThrowsAsync<InvalidOperationException>(() => raw.UpdateKeysAsync(Ct));

        await outgoing.DisposeAsync();
        await WaitForAsync(() => server.Connections.Count == 0 ? server : null);
        await client.StopAsync().WaitAsync(Timeout, Ct);
        await server.StopAsync().WaitAsync(Timeout, Ct);
    }
    [Fact]
    public async Task InvalidInputFailsWithoutStartingAnything()
    {
        await using var session = new RawNodeSession();
        Assert.Throws<FormatException>(() => session.ImportSeed("abcd"));
        Assert.Null(session.PublicId);
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.ListenAsync(Ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => session.ConnectAsync(new string('a', 64), Ct));
        await Assert.ThrowsAsync<FormatException>(() => session.StartAsync(HarnessNetwork.Private, "not-an-endpoint", 0, Ct));
        Assert.False(session.IsRunning);
    }

    internal static async Task<T> WaitForAsync<T>(Func<T?> probe)
        where T : class
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(Timeout);
        while (true)
        {
            if (probe() is { } value)
            {
                return value;
            }

            await Task.Delay(50, timeout.Token);
        }
    }

    internal static void RequireNativeOrSkip()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows())
        {
            Assert.Skip("Native tests cover Linux and Windows only; no other OS is claimed.");
        }

        var load = HyperDhtNativeLibrary.TryLoad();
        if (!load.IsLoaded && !string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_NATIVE"), "1", StringComparison.Ordinal))
        {
            Assert.Skip($"Native asset unavailable for {load.RuntimeIdentifier}: {load.FailureReason}");
        }

        HyperDhtNativeLibrary.EnsureLoaded();
    }

    internal static int FreeLoopbackPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }
}
