using System.Net;
using System.Net.Sockets;

using IT.HyperDHT.Native;

namespace IT.HyperDHT.Tests;

internal static class NativeTestEnvironment
{
    /// <summary>Upper bound for any single native wait so a teardown bug fails the test instead of hanging CI.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Skips unless the native assets load; with <c>ITNET_REQUIRE_NATIVE=1</c> a missing asset fails instead.</summary>
    public static void RequireNativeOrSkip()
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

    /// <summary>Reserves a free loopback UDP port, then releases it for the caller to bind.</summary>
    public static int FreeLoopbackPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }
}

/// <summary>
/// An isolated loopback HyperDHT network: one bootstrapper plus client nodes bound to 127.0.0.1. Nothing here contacts
/// the public network.
/// </summary>
internal sealed class TestNetwork : IAsyncDisposable
{
    private readonly List<HyperDhtNode> _nodes = [];

    private TestNetwork(HyperDhtNode bootstrapper, IPEndPoint endPoint)
    {
        Bootstrapper = bootstrapper;
        BootstrapEndPoint = endPoint;
    }

    public HyperDhtNode Bootstrapper { get; }

    public IPEndPoint BootstrapEndPoint { get; }

    public IReadOnlyList<HyperDhtNode> Nodes => _nodes;

    public static async Task<TestNetwork> CreateAsync(int nodes)
    {
        var endPoint = new IPEndPoint(IPAddress.Loopback, NativeTestEnvironment.FreeLoopbackPort());
        var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(endPoint, cancellationToken: NativeTestEnvironment.Ct)
            .WaitAsync(NativeTestEnvironment.Timeout, NativeTestEnvironment.Ct);
        var network = new TestNetwork(bootstrapper, endPoint);
        try
        {
            for (var i = 0; i < nodes; i++)
            {
                await network.AddNodeAsync();
            }
        }
        catch
        {
            await network.DisposeAsync();
            throw;
        }

        return network;
    }

    public async Task<HyperDhtNode> AddNodeAsync()
    {
        var options = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
        options.BootstrapNodes.Add(BootstrapEndPoint);
        var node = await HyperDhtNode.CreateAsync(options, cancellationToken: NativeTestEnvironment.Ct)
            .WaitAsync(NativeTestEnvironment.Timeout, NativeTestEnvironment.Ct);
        _nodes.Add(node);
        await node.WaitForBootstrappedAsync(NativeTestEnvironment.Ct).WaitAsync(NativeTestEnvironment.Timeout, NativeTestEnvironment.Ct);
        return node;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var node in _nodes)
        {
            await node.DisposeAsync().AsTask().WaitAsync(NativeTestEnvironment.Timeout);
        }

        await Bootstrapper.DisposeAsync().AsTask().WaitAsync(NativeTestEnvironment.Timeout);
    }
}
