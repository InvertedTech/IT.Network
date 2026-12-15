using System.Globalization;

using IT.HyperDHT;

using Microsoft.Extensions.Logging;

namespace IT.Network.Relay;

/// <summary>Runs a relay node until cancelled, writing a heartbeat and periodic statistics.</summary>
internal static class RelayService
{
    public static readonly TimeSpan HeartbeatInterval = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan HeartbeatMaxAge = TimeSpan.FromSeconds(30);

    /// <summary>Starts the node and relay, then loops until <paramref name="cancellationToken"/> is cancelled.</summary>
    /// <param name="started">Test hook: invoked once the relay is listening.</param>
    public static async Task RunAsync(
        RelaySettings settings,
        HyperDhtKeyPair keyPair,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken,
        Action<HyperDhtNode, HyperDhtRelay>? started = null,
        TimeSpan? heartbeatInterval = null)
    {
        var logger = loggerFactory.CreateLogger("IT.Network.Relay");
        var nodeOptions = new HyperDhtNodeOptions
        {
            Network = settings.Network,
            BindAddress = settings.BindAddress,
            Port = settings.Port,
        };
        foreach (var endPoint in settings.BootstrapNodes)
        {
            nodeOptions.BootstrapNodes.Add(endPoint);
        }

        await using var node = await HyperDhtNode.CreateAsync(nodeOptions, loggerFactory, cancellationToken).ConfigureAwait(false);
        await node.WaitForBootstrappedAsync(cancellationToken).ConfigureAwait(false);
        await using var relay = await node.StartRelayAsync(keyPair, settings.Limits, cancellationToken).ConfigureAwait(false);
        var state = await node.GetStateAsync(cancellationToken).ConfigureAwait(false);
        RelayLog.Started(logger, Convert.ToHexStringLower(relay.PublicKey.Span), settings.Network.ToString().ToLowerInvariant(), state.Port);
        started?.Invoke(node, relay);

        var interval = heartbeatInterval ?? HeartbeatInterval;
        var nextStats = DateTimeOffset.UtcNow + settings.StatsInterval;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                HyperDhtRelayStatistics stats;
                using (var probe = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    // The heartbeat proves the native event loop still answers, not just that the process exists.
                    probe.CancelAfter(TimeSpan.FromSeconds(5));
                    state = await node.GetStateAsync(probe.Token).ConfigureAwait(false);
                    stats = await relay.GetStatisticsAsync(probe.Token).ConfigureAwait(false);
                }

                if (relay.Completion.IsCompleted)
                {
                    throw new InvalidOperationException("The relay closed unexpectedly.");
                }

                Heartbeat.Write(settings.HealthFile, state, stats);
                if (DateTimeOffset.UtcNow >= nextStats)
                {
                    nextStats = DateTimeOffset.UtcNow + settings.StatsInterval;
                    RelayLog.Statistics(logger, stats.Sessions, stats.ActivePairs, stats.PendingPairings, stats.PairsTotal, stats.BytesRelayed,
                        stats.SessionsRefused, stats.PairsRefused, stats.PairsClosedIdle, stats.PairsClosedRate, stats.Bans, stats.Saturated);
                }

                await Task.Delay(interval, cancellationToken).ContinueWith(static _ => { }, TaskScheduler.Default).ConfigureAwait(false);
            }
        }
        finally
        {
            Heartbeat.Delete(settings.HealthFile);
        }

        RelayLog.Stopping(logger);
    }
}

internal static partial class RelayLog
{
    [LoggerMessage(1, LogLevel.Information, "Relay listening as {PublicKey} on the {Network} network (UDP port {Port})")]
    public static partial void Started(ILogger logger, string publicKey, string network, int port);

    [LoggerMessage(2, LogLevel.Information,
        "Relay statistics: sessions={Sessions} activePairs={ActivePairs} pendingPairings={PendingPairings} pairsTotal={PairsTotal} bytesRelayed={BytesRelayed} sessionsRefused={SessionsRefused} pairsRefused={PairsRefused} closedIdle={ClosedIdle} closedRate={ClosedRate} bans={Bans} saturated={Saturated}")]
    public static partial void Statistics(ILogger logger, long sessions, long activePairs, long pendingPairings, long pairsTotal, long bytesRelayed,
        long sessionsRefused, long pairsRefused, long closedIdle, long closedRate, long bans, bool saturated);

    [LoggerMessage(3, LogLevel.Information, "Shutting down")]
    public static partial void Stopping(ILogger logger);

    [LoggerMessage(4, LogLevel.Critical, "Relay failed")]
    public static partial void Failed(ILogger logger, Exception exception);
}

/// <summary>Heartbeat file: a UTC millisecond timestamp followed by space-separated counters.</summary>
internal static class Heartbeat
{
    public static void Write(string path, HyperDhtNodeState state, HyperDhtRelayStatistics stats)
    {
        var temp = path + ".tmp";
        File.WriteAllText(temp, string.Create(CultureInfo.InvariantCulture,
            $"{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()} online={state.IsOnline} port={state.Port} sessions={stats.Sessions} activePairs={stats.ActivePairs} pairsTotal={stats.PairsTotal} bytesRelayed={stats.BytesRelayed} saturated={stats.Saturated}\n"));
        File.Move(temp, path, overwrite: true);
    }

    public static bool IsFresh(string path, TimeSpan maxAge)
    {
        try
        {
            var text = File.ReadAllText(path);
            var stamp = long.Parse(text.AsSpan(0, text.IndexOf(' ', StringComparison.Ordinal)), NumberStyles.None, CultureInfo.InvariantCulture);
            return DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeMilliseconds(stamp) <= maxAge;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or ArgumentOutOfRangeException or OverflowException)
        {
            return false;
        }
    }

    public static void Delete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort: a stale file ages out of --healthcheck anyway.
        }
    }
}
