using System.Runtime.InteropServices;

using IT.HyperDHT;
using IT.Network.NatProbe;

// Exit codes: 0 success, 2 probe failed, 64 usage error (EX_USAGE), 70 runtime failure (EX_SOFTWARE).
if (args.Contains("--help"))
{
    Console.WriteLine(ProbeOptions.Usage);
    return 0;
}

if (!ProbeOptions.TryParse(args, out var options, out var error))
{
    Console.Error.WriteLine(error);
    Console.Error.WriteLine(ProbeOptions.Usage);
    return 64;
}

var output = new JsonLineWriter(Console.Out);
using var shutdown = new CancellationTokenSource();
using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
using var sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
try
{
    return await new ProbeRunner(options!, output).RunAsync(shutdown.Token);
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    output.Write("interrupted", static _ => { });
    return 70;
}
catch (Exception ex) when (ex is HyperDhtException or ArgumentException or IOException
                               or IT.HyperDHT.Native.HyperDhtNativeException or IT.HyperDHT.Native.HyperDhtNativeUnavailableException
                               or DllNotFoundException or EntryPointNotFoundException)
{
    output.Write("fatal", w =>
    {
        w.WriteString("type", ex.GetType().Name);
        w.WriteString("message", ex.Message);
    });
    return 70;
}

void Stop(PosixSignalContext context)
{
    context.Cancel = true;
    shutdown.Cancel();
}
