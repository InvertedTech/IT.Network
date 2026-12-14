using System.Buffers;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

using IT.HyperDHT;

namespace IT.Network.NatProbe;

/// <summary>Runs the listen (echo) or connect (measure and verify) side of a probe against a real network.</summary>
internal sealed class ProbeRunner(ProbeOptions options, JsonLineWriter output)
{
    public const int ExitSuccess = 0;
    public const int ExitProbeFailed = 2;
    private const int ChunkSize = 64 * 1024;
    private const int MaxConcurrentEchoes = 16;

    /// <summary>Raised with the listener's public key once it is listening (used by tests).</summary>
    public event Action<ReadOnlyMemory<byte>>? Listening;

    public async Task<int> RunAsync(CancellationToken cancellationToken)
    {
        WriteEnvironment();
        var nodeOptions = new HyperDhtNodeOptions
        {
            Network = options.Public ? HyperDhtNetwork.Public : HyperDhtNetwork.Private,
            BindAddress = options.BindAddress,
            Port = options.Port,
        };
        foreach (var endPoint in options.Bootstrap)
        {
            nodeOptions.BootstrapNodes.Add(endPoint);
        }

        var started = Stopwatch.StartNew();
        await using var node = await HyperDhtNode.CreateAsync(nodeOptions, cancellationToken: cancellationToken).ConfigureAwait(false);
        using (var bootstrap = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            bootstrap.CancelAfter(options.Timeout);
            try
            {
                await node.WaitForBootstrappedAsync(bootstrap.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                await WriteNodeAsync("bootstrap-timeout", node, started.Elapsed, cancellationToken).ConfigureAwait(false);
                return ExitProbeFailed;
            }
        }

        await WriteNodeAsync("bootstrapped", node, started.Elapsed, cancellationToken).ConfigureAwait(false);
        return options.Command == ProbeCommand.Listen
            ? await ListenAsync(node, cancellationToken).ConfigureAwait(false)
            : await ConnectAsync(node, cancellationToken).ConfigureAwait(false);
    }

    private async Task<int> ListenAsync(HyperDhtNode node, CancellationToken cancellationToken)
    {
        using var keyPair = HyperDhtKeyPair.Generate();
        await using var server = await node.ListenAsync(keyPair, cancellationToken: cancellationToken).ConfigureAwait(false);
        output.Write("listening", w => w.WriteString("publicKey", Convert.ToHexStringLower(keyPair.PublicKey.Span)));
        Listening?.Invoke(keyPair.PublicKey);

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (options.Duration is { } duration)
        {
            stop.CancelAfter(duration);
        }

        using var slots = new SemaphoreSlim(MaxConcurrentEchoes);
        var handlers = new List<Task>();
        try
        {
            while (true)
            {
                var stream = await server.AcceptAsync(stop.Token).ConfigureAwait(false);
                handlers.RemoveAll(static t => t.IsCompleted);
                if (!slots.Wait(0))
                {
                    output.Write("connection-rejected", w => w.WriteString("reason", "too many concurrent connections"));
                    await stream.DisposeAsync().ConfigureAwait(false);
                    continue;
                }

                handlers.Add(EchoAsync(node, stream, slots, stop.Token));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // Duration elapsed or shutdown requested.
        }

        await Task.WhenAll(handlers).ConfigureAwait(false);
        var statistics = await node.GetStatisticsAsync(CancellationToken.None).ConfigureAwait(false);
        output.Write("stopped", w => WriteStatistics(w, statistics));
        return ExitSuccess;
    }

    private async Task EchoAsync(HyperDhtNode node, HyperDhtStream stream, SemaphoreSlim slots, CancellationToken cancellationToken)
    {
        var timer = Stopwatch.StartNew();
        long total = 0;
        string? error = null;
        try
        {
            await using (stream.ConfigureAwait(false))
            {
                output.Write("connection", w =>
                {
                    w.WriteString("remoteKeyPrefix", Convert.ToHexStringLower(stream.RemotePublicKey.Span[..4]));
                    w.WriteString("remoteEndPoint", AddressRedaction.Describe(stream.RemoteEndPoint, options.ShowAddresses));
                });

                var buffer = ArrayPool<byte>.Shared.Rent(ChunkSize);
                try
                {
                    int read;
                    while ((read = await stream.ReadAsync(buffer.AsMemory(0, ChunkSize), cancellationToken).ConfigureAwait(false)) > 0)
                    {
                        await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                        total += read;
                    }

                    await stream.CloseAsync(cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or HyperDhtException or OperationCanceledException or ObjectDisposedException)
        {
            error = Describe(ex);
        }
        finally
        {
            slots.Release();
        }

        var statistics = await node.GetStatisticsAsync(CancellationToken.None).ConfigureAwait(false);
        output.Write("connection-closed", w =>
        {
            w.WriteNumber("echoedBytes", total);
            w.WriteNumber("seconds", Math.Round(timer.Elapsed.TotalSeconds, 3));
            w.WriteString("error", error);
            WriteStatistics(w, statistics);
        });
    }

    private async Task<int> ConnectAsync(HyperDhtNode node, CancellationToken cancellationToken)
    {
        using var run = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        run.CancelAfter(options.Timeout);
        var before = await node.GetStatisticsAsync(cancellationToken).ConfigureAwait(false);
        var timer = Stopwatch.StartNew();
        HyperDhtStream stream;
        try
        {
            stream = await node.ConnectAsync(options.RemoteKey, new HyperDhtConnectOptions { LocalConnection = options.LocalConnection }, run.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HyperDhtException or IOException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            var failed = await node.GetStatisticsAsync(CancellationToken.None).ConfigureAwait(false);
            output.Write("result", w =>
            {
                w.WriteBoolean("ok", false);
                w.WriteString("stage", "connect");
                w.WriteNumber("elapsedMs", Math.Round(timer.Elapsed.TotalMilliseconds, 1));
                WriteError(w, ex);
                WriteStatistics(w, failed);
            });
            return ExitProbeFailed;
        }

        var connectMs = timer.Elapsed.TotalMilliseconds;
        var connected = await node.GetStatisticsAsync(cancellationToken).ConfigureAwait(false);
        output.Write("connected", w =>
        {
            w.WriteNumber("connectMs", Math.Round(connectMs, 1));
            w.WriteString("remoteEndPoint", AddressRedaction.Describe(stream.RemoteEndPoint, options.ShowAddresses));
            w.WriteString("path", DescribePath(before, connected));
            WriteStatistics(w, connected);
        });

        var rtts = new List<double>(options.Pings);
        long received = 0;
        bool payloadMatches;
        double bulkSeconds;
        try
        {
            await using (stream.ConfigureAwait(false))
            {
                var ping = new byte[32];
                var pong = new byte[32];
                for (var i = 0; i < options.Pings; i++)
                {
                    RandomNumberGenerator.Fill(ping);
                    var start = Stopwatch.GetTimestamp();
                    await stream.WriteAsync(ping, run.Token).ConfigureAwait(false);
                    await stream.ReadExactlyAsync(pong, run.Token).ConfigureAwait(false);
                    rtts.Add(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
                    if (!ping.AsSpan().SequenceEqual(pong))
                    {
                        throw new InvalidDataException("A ping came back altered.");
                    }
                }

                var payload = new byte[options.Bytes];
                RandomNumberGenerator.Fill(payload);
                var expected = SHA256.HashData(payload);
                var bulk = Stopwatch.StartNew();
                var writer = WriteAllAsync(stream, payload, run.Token);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[ChunkSize];
                while (received < payload.Length)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, payload.Length - received)), run.Token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    hash.AppendData(buffer, 0, read);
                    received += read;
                }

                await writer.ConfigureAwait(false);
                bulkSeconds = bulk.Elapsed.TotalSeconds;
                payloadMatches = received == payload.Length && hash.GetHashAndReset().AsSpan().SequenceEqual(expected);
                await stream.CloseAsync(run.Token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or HyperDhtException or InvalidDataException or ObjectDisposedException
                                       || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            var failed = await node.GetStatisticsAsync(CancellationToken.None).ConfigureAwait(false);
            output.Write("result", w =>
            {
                w.WriteBoolean("ok", false);
                w.WriteString("stage", "transfer");
                w.WriteNumber("connectMs", Math.Round(connectMs, 1));
                w.WriteNumber("pingsCompleted", rtts.Count);
                w.WriteNumber("bytesReceived", received);
                WriteError(w, ex);
                WriteStatistics(w, failed);
            });
            return ExitProbeFailed;
        }

        var after = await node.GetStatisticsAsync(cancellationToken).ConfigureAwait(false);
        output.Write("result", w =>
        {
            w.WriteBoolean("ok", payloadMatches);
            w.WriteNumber("connectMs", Math.Round(connectMs, 1));
            w.WriteString("path", DescribePath(before, connected));
            if (rtts.Count > 0)
            {
                rtts.Sort();
                w.WriteStartObject("rttMs");
                w.WriteNumber("samples", rtts.Count);
                w.WriteNumber("min", Math.Round(rtts[0], 2));
                w.WriteNumber("median", Math.Round(rtts[rtts.Count / 2], 2));
                w.WriteNumber("max", Math.Round(rtts[^1], 2));
                w.WriteEndObject();
            }

            w.WriteStartObject("echo");
            w.WriteNumber("bytes", options.Bytes);
            w.WriteNumber("bytesReceived", received);
            w.WriteBoolean("sha256Match", payloadMatches);
            w.WriteNumber("seconds", Math.Round(bulkSeconds, 3));
            w.WriteNumber("roundTripMbps", Math.Round(options.Bytes * 8 / bulkSeconds / 1e6, 2));
            w.WriteEndObject();
            WriteStatistics(w, after);
        });
        return payloadMatches ? ExitSuccess : ExitProbeFailed;
    }

    private static async Task WriteAllAsync(HyperDhtStream stream, byte[] payload, CancellationToken cancellationToken)
    {
        for (var offset = 0; offset < payload.Length; offset += ChunkSize)
        {
            await stream.WriteAsync(payload.AsMemory(offset, Math.Min(ChunkSize, payload.Length - offset)), cancellationToken).ConfigureAwait(false);
        }

        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Which traversal counter moved during the connect: the strategy the native node actually used.</summary>
    internal static string DescribePath(HyperDhtNodeStatistics before, HyperDhtNodeStatistics after)
    {
        var paths = new List<string>(4);
        if (after.PunchesOpen > before.PunchesOpen)
        {
            paths.Add("open");
        }

        if (after.PunchesConsistent > before.PunchesConsistent)
        {
            paths.Add("holepunch-consistent");
        }

        if (after.PunchesRandom > before.PunchesRandom)
        {
            paths.Add("holepunch-random");
        }

        if (after.RelaySuccesses > before.RelaySuccesses)
        {
            paths.Add("relay");
        }

        return paths.Count == 0 ? "unclassified" : string.Join('+', paths);
    }

    private void WriteEnvironment() =>
        output.Write("environment", w =>
        {
            w.WriteString("command", options.Command == ProbeCommand.Listen ? "listen" : "connect");
            w.WriteString("probeVersion", typeof(ProbeRunner).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);
            w.WriteString("os", RuntimeInformation.OSDescription);
            w.WriteString("rid", RuntimeInformation.RuntimeIdentifier);
            w.WriteString("framework", RuntimeInformation.FrameworkDescription);
            w.WriteString("network", options.Public ? "public" : "private");
            w.WriteStartArray("bootstrap");
            foreach (var endPoint in options.Bootstrap)
            {
                w.WriteStringValue(AddressRedaction.Describe(endPoint, options.ShowAddresses));
            }

            w.WriteEndArray();
            w.WriteBoolean("localConnection", options.LocalConnection);
            w.WriteBoolean("addressesRedacted", !options.ShowAddresses);
        });

    private async Task WriteNodeAsync(string eventName, HyperDhtNode node, TimeSpan elapsed, CancellationToken cancellationToken)
    {
        var state = await node.GetStateAsync(cancellationToken).ConfigureAwait(false);
        output.Write(eventName, w =>
        {
            w.WriteNumber("elapsedMs", Math.Round(elapsed.TotalMilliseconds, 1));
            w.WriteBoolean("online", state.IsOnline);
            w.WriteBoolean("bootstrapped", state.IsBootstrapped);
            w.WriteBoolean("persistent", state.IsPersistent);
            w.WriteBoolean("degraded", state.IsDegraded);
            w.WriteNumber("boundPort", state.Port);
            w.WriteString("publicEndPoint", AddressRedaction.Describe(state.PublicEndPoint, options.ShowAddresses));
            if (state.PublicEndPoint is { } publicEndPoint)
            {
                w.WriteBoolean("portPreserved", publicEndPoint.Port == state.Port);
            }
        });
    }

    private static void WriteStatistics(Utf8JsonWriter w, HyperDhtNodeStatistics s)
    {
        w.WriteStartObject("stats");
        w.WriteNumber("punchesOpen", s.PunchesOpen);
        w.WriteNumber("punchesConsistent", s.PunchesConsistent);
        w.WriteNumber("punchesRandom", s.PunchesRandom);
        w.WriteNumber("relayAttempts", s.RelayAttempts);
        w.WriteNumber("relaySuccesses", s.RelaySuccesses);
        w.WriteNumber("relayAborts", s.RelayAborts);
        w.WriteEndObject();
    }

    private static void WriteError(Utf8JsonWriter w, Exception ex)
    {
        w.WriteStartObject("error");
        w.WriteString("type", ex.GetType().Name);
        if (ex is HyperDhtException dht)
        {
            w.WriteString("domain", dht.Domain.ToString());
            w.WriteNumber("nativeCode", dht.NativeCode);
            w.WriteString("nativeMessage", dht.NativeMessage);
        }

        w.WriteString("message", ex is OperationCanceledException ? "timed out" : ex.Message);
        w.WriteEndObject();
    }

    private static string Describe(Exception ex) =>
        ex is HyperDhtException dht ? $"{ex.GetType().Name} {dht.Domain} {dht.NativeCode}: {ex.Message}" : $"{ex.GetType().Name}: {ex.Message}";
}
