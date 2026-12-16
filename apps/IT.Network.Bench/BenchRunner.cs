using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

using IT.HyperDHT;
using IT.HyperDHT.Native;
using IT.Identity;
using IT.Network.Connectivity;
using IT.Network.Security;
using IT.Network.Security.Tls;

namespace IT.Network.Bench;

/// <summary>One measured scenario.</summary>
internal sealed record ScenarioResult(string Name, string Unit, Distribution Distribution, long AllocatedBytes, string Description);

/// <summary>Where and with what the run happened. Contains no keys, peer IDs or addresses.</summary>
internal sealed record BenchEnvironment(
    string Os, string OsArchitecture, string ProcessArchitecture, string RuntimeIdentifier, string Framework,
    int ProcessorCount, bool ServerGc, string Version, string NativeRuntime, DateTimeOffset StartedAt);

/// <summary>The benchmark report.</summary>
internal sealed record BenchReport(
    BenchEnvironment Environment, BenchOptions Options, IReadOnlyList<ScenarioResult> Results, SecureSessionParameters PqcSession,
    string PqcPath, HyperDhtNodeStatistics ClientNodeStatistics, long PeakWorkingSetBytes, long ManagedHeapBytes,
    IReadOnlyList<int> GcCollections, TimeSpan Elapsed);

/// <summary>
/// Runs the scenarios on an isolated loopback network: a private bootstrapper and two nodes in this process. Both peers
/// run here, so allocations and CPU include both ends; the loopback path measures the stack, not a network.
/// </summary>
internal sealed class BenchRunner(BenchOptions options, TextWriter log)
{
    private const byte ConnectProbe = (byte)'C';
    private const byte Ping = (byte)'P';
    private const byte Sink = (byte)'S';
    private const int PingSize = 64;
    private const int ChunkSize = 64 * 1024;
    private static readonly ReadOnlyMemory<byte> ConnectCommand = new[] { ConnectProbe };
    private static readonly ReadOnlyMemory<byte> PingCommand = new[] { Ping };
    private static readonly ReadOnlyMemory<byte> SinkAck = new[] { Sink };

    public async Task<BenchReport> RunAsync(CancellationToken ct)
    {
        var started = DateTimeOffset.UtcNow;
        var total = Stopwatch.StartNew();
        var load = HyperDhtNativeLibrary.TryLoad();
        if (!load.IsLoaded)
        {
            throw new HyperDhtNativeUnavailableException(load.FailureReason ?? "native library not loaded");
        }

        var environment = new BenchEnvironment(
            RuntimeInformation.OSDescription, RuntimeInformation.OSArchitecture.ToString(), RuntimeInformation.ProcessArchitecture.ToString(),
            RuntimeInformation.RuntimeIdentifier, RuntimeInformation.FrameworkDescription, System.Environment.ProcessorCount,
            System.Runtime.GCSettings.IsServerGC,
            typeof(AdaptiveConnector).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown",
            load.RuntimeIdentifier, started);

        var bootstrapEndPoint = new IPEndPoint(IPAddress.Loopback, FreeUdpPort());
        await using var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(bootstrapEndPoint, cancellationToken: ct);
        await using var serverNode = await HyperDhtNode.CreateAsync(NodeOptions(bootstrapEndPoint), cancellationToken: ct);
        await using var clientNode = await HyperDhtNode.CreateAsync(NodeOptions(bootstrapEndPoint), cancellationToken: ct);
        await serverNode.WaitForBootstrappedAsync(ct);
        await clientNode.WaitForBootstrappedAsync(ct);
        log.WriteLine("isolated loopback network ready");

        var results = new List<ScenarioResult>();
        using var serving = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var servers = new List<Task>();

        using var rawKey = HyperDhtKeyPair.Generate();
        await using var rawServer = await serverNode.ListenAsync(rawKey, cancellationToken: ct);
        servers.Add(AcceptLoopAsync(async t => await rawServer.AcceptAsync(t), serving.Token));
        await MeasureTransportAsync("raw", "encrypted HyperDHT stream (classical, not PQC)",
            async t => (Stream)await clientNode.ConnectAsync(rawKey.PublicKey, cancellationToken: t), results, ct);

        var provider = new TlsSecureSessionProvider();
        using var serverIdentity = IdentityKey.Generate();
        using var clientIdentity = IdentityKey.Generate();
        using var pqcServerKey = HyperDhtKeyPair.Generate();
        using var pqcClientKey = HyperDhtKeyPair.Generate();
        await using var listener = await AdaptiveListener.StartAsync(serverNode, pqcServerKey, provider, serverIdentity, new AdaptiveListenerOptions(), cancellationToken: ct);
        servers.Add(AcceptLoopAsync(async t => await listener.AcceptAsync(t), serving.Token));
        var connector = new AdaptiveConnector(clientNode, pqcClientKey, provider, clientIdentity, new AdaptiveConnectionOptions());
        SecureSessionParameters? parameters = null;
        string? path = null;
        await MeasureTransportAsync("pqc", "adaptive session, mutually authenticated hybrid PQC TLS 1.3 over HyperDHT", async t =>
        {
            var connection = await connector.ConnectAsync(pqcServerKey.PublicKey, serverIdentity.PeerId, t);
            parameters ??= connection.Session.Transport!.Parameters;
            path ??= connection.Path.ToString();
            return new OwningStream(connection.Session, connection);
        }, results, ct);

        var statistics = await clientNode.GetStatisticsAsync(ct);
        await serving.CancelAsync();
        foreach (var server in servers)
        {
            try
            {
                await server;
            }
            catch (OperationCanceledException)
            {
            }
        }

        using var process = Process.GetCurrentProcess();
        process.Refresh();
        return new BenchReport(environment, options, results, parameters!, path!, statistics, process.PeakWorkingSet64,
            GC.GetTotalMemory(forceFullCollection: false), [GC.CollectionCount(0), GC.CollectionCount(1), GC.CollectionCount(2)], total.Elapsed);
    }

    private async Task MeasureTransportAsync(string prefix, string description, Func<CancellationToken, Task<Stream>> connect, List<ScenarioResult> results, CancellationToken ct)
    {
        // One unmeasured warm-up connection per transport (JIT, first handshake).
        await using (var warmUp = await connect(ct))
        {
            await ConnectProbeAsync(warmUp, ct);
        }

        results.Add(await MeasureAsync($"{prefix}.connect", "ms", $"connection setup plus a 1-byte round trip; {description}", options.Connects, async () =>
        {
            var start = Stopwatch.GetTimestamp();
            await using var stream = await connect(ct);
            await ConnectProbeAsync(stream, ct);
            return Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        }));

        await using var session = await connect(ct);
        var ping = RandomNumberGenerator.GetBytes(PingSize);
        var pong = new byte[PingSize];
        results.Add(await MeasureAsync($"{prefix}.round-trip", "µs", $"{PingSize}-byte echo on one open connection; {description}", options.RoundTrips, async () =>
        {
            var start = Stopwatch.GetTimestamp();
            await session.WriteAsync(PingCommand, ct);
            await session.WriteAsync(ping, ct);
            await session.FlushAsync(ct);
            await session.ReadExactlyAsync(pong, ct);
            var elapsed = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
            return pong.AsSpan().SequenceEqual(ping) ? elapsed : throw new InvalidDataException("echo mismatch");
        }));

        var chunk = RandomNumberGenerator.GetBytes(ChunkSize);
        var bytes = (long)options.Megabytes * 1024 * 1024;
        var header = new byte[9];
        header[0] = Sink;
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(1), bytes);
        var ack = new byte[1];
        results.Add(await MeasureAsync($"{prefix}.throughput", "MiB/s", $"{options.Megabytes} MiB one way until the receiver acknowledged every byte; {description}", options.Transfers, async () =>
        {
            var start = Stopwatch.GetTimestamp();
            await session.WriteAsync(header, ct);
            for (var sent = 0L; sent < bytes; sent += ChunkSize)
            {
                await session.WriteAsync(chunk.AsMemory(0, (int)Math.Min(ChunkSize, bytes - sent)), ct);
            }

            await session.FlushAsync(ct);
            await session.ReadExactlyAsync(ack, ct);
            return options.Megabytes / Stopwatch.GetElapsedTime(start).TotalSeconds;
        }));
    }

    private async Task<ScenarioResult> MeasureAsync(string name, string unit, string description, int iterations, Func<Task<double>> iteration)
    {
        log.WriteLine($"{name}: {iterations} iterations");
        var samples = new List<double>(iterations);
        var allocatedBefore = GC.GetTotalAllocatedBytes(precise: true);
        for (var i = 0; i < iterations; i++)
        {
            samples.Add(await iteration());
        }

        var allocated = GC.GetTotalAllocatedBytes(precise: true) - allocatedBefore;
        return new ScenarioResult(name, unit, Distribution.Of(samples), allocated / iterations, description);
    }

    private static async Task ConnectProbeAsync(Stream stream, CancellationToken ct)
    {
        await stream.WriteAsync(ConnectCommand, ct);
        await stream.FlushAsync(ct);
        var reply = new byte[1];
        await stream.ReadExactlyAsync(reply, ct);
    }

    private static async Task AcceptLoopAsync(Func<CancellationToken, Task<Stream>> accept, CancellationToken ct)
    {
        var connections = new List<Task>();
        try
        {
            while (true)
            {
                var stream = await accept(ct);
                connections.Add(ServeAsync(stream, ct));
            }
        }
        finally
        {
            await Task.WhenAll(connections.Select(async c =>
            {
                try
                {
                    await c;
                }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or HyperDhtException or ObjectDisposedException)
                {
                }
            }));
        }
    }

    /// <summary>Peer side: answers connect probes, echoes pings, drains sinks and acknowledges them.</summary>
    private static async Task ServeAsync(Stream stream, CancellationToken ct)
    {
        await using var owned = stream;
        var command = new byte[1];
        var ping = new byte[PingSize];
        var length = new byte[8];
        var buffer = new byte[ChunkSize];
        while (await stream.ReadAsync(command, ct) == 1)
        {
            switch (command[0])
            {
                case ConnectProbe:
                    await stream.WriteAsync(ConnectCommand, ct);
                    break;
                case Ping:
                    await stream.ReadExactlyAsync(ping, ct);
                    await stream.WriteAsync(ping, ct);
                    break;
                case Sink:
                    await stream.ReadExactlyAsync(length, ct);
                    for (var remaining = BinaryPrimitives.ReadInt64LittleEndian(length); remaining > 0;)
                    {
                        var read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, remaining)), ct);
                        remaining -= read > 0 ? read : throw new EndOfStreamException();
                    }

                    await stream.WriteAsync(SinkAck, ct);
                    break;
                default:
                    throw new InvalidDataException($"unknown command {command[0]}");
            }

            await stream.FlushAsync(ct);
        }
    }

    private static HyperDhtNodeOptions NodeOptions(IPEndPoint bootstrap)
    {
        var nodeOptions = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
        nodeOptions.BootstrapNodes.Add(bootstrap);
        return nodeOptions;
    }

    private static int FreeUdpPort()
    {
        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)probe.LocalEndPoint!).Port;
    }

    /// <summary>A session stream that also disposes the connection that owns it.</summary>
    private sealed class OwningStream(Stream inner, IAsyncDisposable owner) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override async ValueTask DisposeAsync()
        {
            await owner.DisposeAsync();
            await base.DisposeAsync();
        }
    }
}
