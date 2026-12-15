using System.Runtime.InteropServices;

using IT.HyperDHT;
using IT.Identity;
using IT.Network.Relay;

using Microsoft.Extensions.Logging;

// Exit codes: 0 success or clean shutdown, 1 unhealthy (--healthcheck), 64 usage error (EX_USAGE),
// 66 key or passphrase file unusable (EX_NOINPUT), 70 runtime failure (EX_SOFTWARE).
if (args.Contains("--help"))
{
    Console.WriteLine(RelaySettings.Usage);
    return 0;
}

if (!RelaySettings.TryParse(args, Environment.GetEnvironmentVariable, out var settings, out var error))
{
    Console.Error.WriteLine(error);
    Console.Error.WriteLine(RelaySettings.Usage);
    return 64;
}

if (settings!.Command == RelayCommand.HealthCheck)
{
    return Heartbeat.IsFresh(settings.HealthFile, RelayService.HeartbeatMaxAge) ? 0 : 1;
}

using var shutdown = new CancellationTokenSource();
using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
using var sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);

HyperDhtKeyPair keyPair;
try
{
    keyPair = settings.Command == RelayCommand.InitKey
        ? await RelayKeyStore.CreateAsync(settings.KeyFile, settings.PassphraseFile, shutdown.Token)
        : await RelayKeyStore.LoadAsync(settings.KeyFile, settings.PassphraseFile, shutdown.Token);
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or KeyFileException)
{
    // The message names files and lengths only, never the passphrase or key material.
    Console.Error.WriteLine($"Relay key unavailable: {ex.Message}");
    return 66;
}

using (keyPair)
{
    if (settings.Command is RelayCommand.InitKey or RelayCommand.PrintPublicKey)
    {
        Console.WriteLine(Convert.ToHexStringLower(keyPair.PublicKey.Span));
        return 0;
    }

    using var loggerFactory = LoggerFactory.Create(builder =>
    {
        if (settings.JsonLogs)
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
    var logger = loggerFactory.CreateLogger("IT.Network.Relay");

    try
    {
        await RelayService.RunAsync(settings, keyPair, loggerFactory, shutdown.Token);
        return 0;
    }
    catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
    {
        RelayLog.Stopping(logger);
        return 0;
    }
    catch (Exception ex) when (ex is HyperDhtException or ArgumentException or InvalidOperationException or OperationCanceledException or IOException
                                   or UnauthorizedAccessException or IT.HyperDHT.Native.HyperDhtNativeException
                                   or IT.HyperDHT.Native.HyperDhtNativeUnavailableException or DllNotFoundException or EntryPointNotFoundException)
    {
        RelayLog.Failed(logger, ex);
        return 70;
    }
}

void Stop(PosixSignalContext context)
{
    context.Cancel = true;
    shutdown.Cancel();
}