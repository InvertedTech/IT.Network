using System.Globalization;
using System.Runtime.InteropServices;

using IT.HyperDHT;
using IT.HyperDHT.Bootstrap;

using Microsoft.Extensions.Logging;

// Exit codes: 0 clean shutdown, 1 unhealthy (--healthcheck), 64 usage error (EX_USAGE), 70 runtime failure (EX_SOFTWARE).
if (args.Contains("--help"))
{
    Console.WriteLine(BootstrapSettings.Usage);
    return 0;
}

if (!BootstrapSettings.TryParse(args, Environment.GetEnvironmentVariable, out var settings, out var healthCheck, out var error))
{
    Console.Error.WriteLine(error);
    Console.Error.WriteLine(BootstrapSettings.Usage);
    return 64;
}

if (healthCheck)
{
    return Heartbeat.IsFresh(settings!.HealthFile, TimeSpan.FromSeconds(30)) ? 0 : 1;
}

using var loggerFactory = LoggerFactory.Create(builder =>
{
    if (settings!.JsonLogs)
    {
        builder.AddJsonConsole(o => o.UseUtcTimestamp = true);
    }
    else
    {
        builder.AddSimpleConsole(o =>
        {
            o.SingleLine = true;
            o.UseUtcTimestamp = true;
            o.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
        });
    }
});
var logger = loggerFactory.CreateLogger("IT.HyperDHT.Bootstrap");

using var shutdown = new CancellationTokenSource();
using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
using var sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);

try
{
    await using var node = await HyperDhtNode.CreateBootstrapperAsync(settings!.EndPoint, bindAddress: settings.BindAddress, loggerFactory: loggerFactory, cancellationToken: shutdown.Token);
    var state = await node.GetStateAsync(shutdown.Token);
    BootstrapLog.Started(logger, settings.EndPoint.ToString(), settings.BindAddress?.ToString() ?? settings.EndPoint.Address.ToString(), state.Port);

    while (!shutdown.IsCancellationRequested)
    {
        using (var probe = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
        {
            // The heartbeat proves the native event loop still answers, not just that the process exists.
            probe.CancelAfter(TimeSpan.FromSeconds(5));
            state = await node.GetStateAsync(probe.Token);
        }

        Heartbeat.Write(settings.HealthFile, state);
        BootstrapLog.Heartbeat(logger, state.IsOnline, state.IsBootstrapped, state.Port);
        await Task.Delay(TimeSpan.FromSeconds(10), shutdown.Token).ContinueWith(static _ => { }, TaskScheduler.Default);
    }

    BootstrapLog.Stopping(logger);
    return 0;
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    BootstrapLog.Stopping(logger);
    return 0;
}
catch (Exception ex) when (ex is HyperDhtException or ArgumentException or OperationCanceledException or IOException or UnauthorizedAccessException
                               or IT.HyperDHT.Native.HyperDhtNativeException or IT.HyperDHT.Native.HyperDhtNativeUnavailableException or DllNotFoundException or EntryPointNotFoundException)
{
    BootstrapLog.Failed(logger, ex);
    return 70;
}
finally
{
    Heartbeat.Delete(settings!.HealthFile);
}

void Stop(PosixSignalContext context)
{
    context.Cancel = true;
    shutdown.Cancel();
}

internal static partial class BootstrapLog
{
    [LoggerMessage(1, LogLevel.Information, "Bootstrap node advertising {EndPoint} (bound {BindAddress}:{Port})")]
    public static partial void Started(ILogger logger, string endPoint, string bindAddress, int port);

    [LoggerMessage(2, LogLevel.Debug, "Heartbeat: online={Online} bootstrapped={Bootstrapped} port={Port}")]
    public static partial void Heartbeat(ILogger logger, bool online, bool bootstrapped, int port);

    [LoggerMessage(3, LogLevel.Information, "Shutting down")]
    public static partial void Stopping(ILogger logger);

    [LoggerMessage(4, LogLevel.Critical, "Bootstrap node failed")]
    public static partial void Failed(ILogger logger, Exception exception);
}

internal static class Heartbeat
{
    public static void Write(string path, HyperDhtNodeState state)
    {
        var temp = path + ".tmp";
        File.WriteAllText(temp, string.Create(CultureInfo.InvariantCulture, $"{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()} online={state.IsOnline} port={state.Port}\n"));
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
