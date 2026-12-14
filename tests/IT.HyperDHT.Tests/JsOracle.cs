using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace IT.HyperDHT.Tests;

/// <summary>
/// Runs the pinned JS hyperdht test oracle (<c>tests/interop/oracle.js</c>) as a child process. Node.js is used only as an
/// interoperability oracle in tests, never in production.
/// </summary>
internal sealed class JsOracle : IAsyncDisposable
{
    private readonly Process _process;
    private readonly Channel<JsonElement> _events = Channel.CreateUnbounded<JsonElement>();
    private readonly StringBuilder _stderr = new();
    private readonly Task _pump;

    private JsOracle(Process process)
    {
        _process = process;
        _process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not null)
            {
                lock (_stderr)
                {
                    _stderr.AppendLine(e.Data);
                }
            }
        };
        _process.BeginErrorReadLine();
        _pump = Task.Run(PumpAsync);
    }

    /// <summary>
    /// Skips unless Node.js and the pinned package for <paramref name="version"/> are installed. With
    /// <c>ITNET_REQUIRE_INTEROP=1</c> a missing oracle fails instead.
    /// </summary>
    public static void RequireOrSkip(string version, string package = "hyperdht")
    {
        var reason = FindMissing(version, package);
        if (reason is null)
        {
            return;
        }

        if (string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_INTEROP"), "1", StringComparison.Ordinal))
        {
            Assert.Fail($"ITNET_REQUIRE_INTEROP=1 but the JS oracle is unavailable: {reason}");
        }

        Assert.Skip($"JS oracle unavailable: {reason}");
    }

    public static JsOracle Start(string version, IPEndPoint bootstrap, params string[] command) => StartScript("oracle.js", "hyperdht", version, bootstrap, command);

    /// <summary>Runs <paramref name="script"/> from tests/interop against the pinned <paramref name="package"/> directory.</summary>
    public static JsOracle StartScript(string script, string package, string version, IPEndPoint bootstrap, params string[] command)
    {
        var start = new ProcessStartInfo(NodeExecutable)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(Path.Combine(InteropDirectory!, script));
        start.ArgumentList.Add(PackageDirectory(package, version));
        start.ArgumentList.Add(bootstrap.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        foreach (var arg in command)
        {
            start.ArgumentList.Add(arg);
        }

        return new JsOracle(Process.Start(start) ?? throw new InvalidOperationException("Node.js did not start."));
    }

    /// <summary>Waits for the next event named <paramref name="name"/>; an oracle error or exit fails the test.</summary>
    public async Task<JsonElement> WaitForAsync(string name)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(NativeTestEnvironment.Ct);
        timeout.CancelAfter(NativeTestEnvironment.Timeout);
        try
        {
            while (await _events.Reader.WaitToReadAsync(timeout.Token))
            {
                var element = await _events.Reader.ReadAsync(timeout.Token);
                var kind = element.GetProperty("event").GetString();
                if (kind == name)
                {
                    return element;
                }

                if (kind is "error" or "connection-error")
                {
                    Assert.Fail($"JS oracle reported {kind}: {element.GetProperty("message").GetString()}\n{Stderr}");
                }
            }
        }
        catch (OperationCanceledException) when (!NativeTestEnvironment.Ct.IsCancellationRequested)
        {
            Assert.Fail($"Timed out waiting for JS oracle event '{name}'.\n{Stderr}");
        }

        Assert.Fail($"JS oracle exited (code {ExitCodeOrNull()}) before event '{name}'.\n{Stderr}");
        return default;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            _process.StandardInput.Close();
            using var exit = new CancellationTokenSource(NativeTestEnvironment.Timeout);
            await _process.WaitForExitAsync(exit.Token);
        }
        catch (OperationCanceledException)
        {
            _process.Kill(entireProcessTree: true);
        }
        finally
        {
            await _pump;
            _process.Dispose();
        }
    }

    private static string? InteropDirectory { get; } = FindInteropDirectory();

    private static string NodeExecutable => Environment.GetEnvironmentVariable("ITNET_NODE") is { Length: > 0 } node ? node : "node";

    private static string PackageDirectory(string package, string version) => Path.Combine(InteropDirectory!, package + "-" + version);

    private string Stderr
    {
        get
        {
            lock (_stderr)
            {
                return _stderr.Length == 0 ? "(no stderr)" : "stderr:\n" + _stderr;
            }
        }
    }

    private async Task PumpAsync()
    {
        try
        {
            while (await _process.StandardOutput.ReadLineAsync() is { } line)
            {
                if (line.Length == 0)
                {
                    continue;
                }

                using var document = JsonDocument.Parse(line);
                await _events.Writer.WriteAsync(document.RootElement.Clone());
            }

            _events.Writer.TryComplete();
        }
        catch (Exception ex)
        {
            _events.Writer.TryComplete(ex);
        }
    }

    private string ExitCodeOrNull() => _process.HasExited ? _process.ExitCode.ToString(System.Globalization.CultureInfo.InvariantCulture) : "running";

    private static string? FindMissing(string version, string package)
    {
        if (InteropDirectory is null)
        {
            return "tests/interop was not found above the test output directory.";
        }

        var manifest = Path.Combine(PackageDirectory(package, version), "node_modules", package, "package.json");
        if (!File.Exists(manifest))
        {
            return $"{manifest} is missing; run `npm ci --ignore-scripts` in tests/interop/{package}-{version}.";
        }

        try
        {
            using var probe = Process.Start(new ProcessStartInfo(NodeExecutable, "--version")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
            });
            if (probe is null || !probe.WaitForExit(10_000) || probe.ExitCode != 0)
            {
                return $"`{NodeExecutable} --version` failed.";
            }
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return $"Node.js ({NodeExecutable}) could not be started: {ex.Message}";
        }

        return null;
    }

    private static string? FindInteropDirectory()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "tests", "interop", "oracle.js");
            if (File.Exists(candidate))
            {
                return Path.GetDirectoryName(candidate);
            }
        }

        return null;
    }
}
