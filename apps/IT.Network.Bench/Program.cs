using System.Runtime.InteropServices;

using IT.HyperDHT;
using IT.HyperDHT.Native;
using IT.Network.Bench;

// Exit codes: 0 success, 64 usage error (EX_USAGE), 70 runtime failure (EX_SOFTWARE).
if (args.Contains("--help"))
{
    Console.WriteLine(BenchOptions.Usage);
    return 0;
}

if (!BenchOptions.TryParse(args, out var options, out var error))
{
    Console.Error.WriteLine(error);
    Console.Error.WriteLine(BenchOptions.Usage);
    return 64;
}

using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(options.TimeoutSeconds));
using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
using var sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
try
{
    var report = await new BenchRunner(options, Console.Error).RunAsync(shutdown.Token);
    Console.Write(ReportWriter.ToMarkdown(report));
    if (options.JsonPath is not null)
    {
        await using var json = File.Create(options.JsonPath);
        ReportWriter.WriteJson(report, json);
    }

    return 0;
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    Console.Error.WriteLine("benchmark interrupted or timed out");
    return 70;
}
catch (Exception ex) when (ex is HyperDhtException or HyperDhtNativeException or HyperDhtNativeUnavailableException or IOException
                               or InvalidDataException or DllNotFoundException or EntryPointNotFoundException)
{
    Console.Error.WriteLine($"benchmark failed: {ex.GetType().Name}: {ex.Message}");
    return 70;
}

void Stop(PosixSignalContext context)
{
    context.Cancel = true;
    shutdown.Cancel();
}
