using System.Diagnostics;
using System.IO.Pipelines;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace IT.Network.Multiplexing.Tests;

internal static class TestUtil
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Two multiplexers over an in-memory pipe (raw framing, test only).</summary>
    public static (Multiplexer A, Multiplexer B) CreatePair(MultiplexerOptions? a = null, MultiplexerOptions? b = null)
    {
        var (sa, sb) = DuplexStream.CreatePair();
        var ma = new Multiplexer(sa, a, null, ownsStream: true);
        var mb = new Multiplexer(sb, b, null, ownsStream: true);
        ma.Start();
        mb.Start();
        return (ma, mb);
    }

    public static async Task<T> WithTimeout<T>(this Task<T> task) => await task.WaitAsync(Timeout, Ct);

    public static async Task WithTimeout(this Task task) => await task.WaitAsync(Timeout, Ct);

    public static async Task<T> WithTimeout<T>(this ValueTask<T> task) => await task.AsTask().WaitAsync(Timeout, Ct);

    public static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    public static string Text(ReadOnlyMemory<byte> bytes) => Encoding.UTF8.GetString(bytes.Span);

    public static byte[] Payload(int length)
    {
        var bytes = new byte[length];
        for (var i = 0; i < length; i++)
        {
            bytes[i] = (byte)((i * 31) + 7);
        }

        return bytes;
    }
}

/// <summary>One end of an in-memory full-duplex byte stream.</summary>
internal sealed class DuplexStream(PipeReader reader, PipeWriter writer) : Stream
{
    private readonly Stream _in = reader.AsStream();
    private readonly Stream _out = writer.AsStream();

    public static (DuplexStream A, DuplexStream B) CreatePair()
    {
        var ab = new Pipe();
        var ba = new Pipe();
        return (new DuplexStream(ba.Reader, ab.Writer), new DuplexStream(ab.Reader, ba.Writer));
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) => _in.Read(buffer, offset, count);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _in.ReadAsync(buffer, cancellationToken);

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => _in.ReadAsync(buffer, offset, count, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count) => _out.Write(buffer, offset, count);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => _out.WriteAsync(buffer, cancellationToken);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => _out.WriteAsync(buffer, offset, count, cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            writer.Complete();
            reader.Complete();
        }

        base.Dispose(disposing);
    }
}

/// <summary>A test peer that reads and writes uint24-framed Protomux messages directly.</summary>
internal sealed class RawPeer(Stream stream) : IAsyncDisposable
{
    public Stream Stream { get; } = stream;

    public async Task WriteFrameAsync(byte[] frame)
    {
        var buffer = new byte[3 + frame.Length];
        buffer[0] = (byte)frame.Length;
        buffer[1] = (byte)(frame.Length >> 8);
        buffer[2] = (byte)(frame.Length >> 16);
        frame.CopyTo(buffer, 3);
        await Stream.WriteAsync(buffer, TestUtil.Ct);
        await Stream.FlushAsync(TestUtil.Ct);
    }

    public Task WriteFrameAsync(string hex) => WriteFrameAsync(Convert.FromHexString(hex));

    public async Task<byte[]> ReadFrameAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestUtil.Ct);
        timeout.CancelAfter(TestUtil.Timeout);
        var header = new byte[3];
        await Stream.ReadExactlyAsync(header, timeout.Token);
        var frame = new byte[header[0] | (header[1] << 8) | (header[2] << 16)];
        await Stream.ReadExactlyAsync(frame, timeout.Token);
        return frame;
    }

    public async Task<string> ReadFrameHexAsync() => Convert.ToHexStringLower(await ReadFrameAsync());

    public ValueTask DisposeAsync() => Stream.DisposeAsync();
}

/// <summary>
/// Runs the pinned JS Protomux oracle (<c>tests/interop/protomux-oracle.js</c>). Node.js is used only as an
/// interoperability oracle in tests, never in production.
/// </summary>
internal sealed class ProtomuxOracle : IAsyncDisposable
{
    public const string Version = "3.13.1";

    private readonly Process _process;
    private readonly Channel<JsonElement> _events = Channel.CreateUnbounded<JsonElement>();
    private readonly StringBuilder _stderr = new();
    private readonly Task _pump;

    private ProtomuxOracle(Process process)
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

    private static string? InteropDirectory { get; } = FindInteropDirectory();

    private static string NodeExecutable => Environment.GetEnvironmentVariable("ITNET_NODE") is { Length: > 0 } node ? node : "node";

    private static string PackageDirectory => Path.Combine(InteropDirectory!, "protomux-" + Version);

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

    /// <summary>Skips unless Node.js and the pinned package are installed; with <c>ITNET_REQUIRE_INTEROP=1</c> a missing oracle fails.</summary>
    public static void RequireOrSkip()
    {
        var reason = FindMissing();
        if (reason is null)
        {
            return;
        }

        if (string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_INTEROP"), "1", StringComparison.Ordinal))
        {
            Assert.Fail($"ITNET_REQUIRE_INTEROP=1 but the Protomux oracle is unavailable: {reason}");
        }

        Assert.Skip($"Protomux oracle unavailable: {reason}");
    }

    public static ProtomuxOracle Start(params string[] command)
    {
        var start = new ProcessStartInfo(NodeExecutable)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            StandardOutputEncoding = Encoding.UTF8,
        };
        start.ArgumentList.Add(Path.Combine(InteropDirectory!, "protomux-oracle.js"));
        start.ArgumentList.Add(PackageDirectory);
        foreach (var arg in command)
        {
            start.ArgumentList.Add(arg);
        }

        return new ProtomuxOracle(Process.Start(start) ?? throw new InvalidOperationException("Node.js did not start."));
    }

    /// <summary>Waits for the next event named <paramref name="name"/>; an oracle error or exit fails the test.</summary>
    public async Task<JsonElement> WaitForAsync(string name, Func<JsonElement, bool>? filter = null)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestUtil.Ct);
        timeout.CancelAfter(TestUtil.Timeout);
        try
        {
            while (await _events.Reader.WaitToReadAsync(timeout.Token))
            {
                var element = await _events.Reader.ReadAsync(timeout.Token);
                var kind = element.GetProperty("event").GetString();
                if (kind == name && (filter is null || filter(element)))
                {
                    return element;
                }

                if (kind == "error")
                {
                    Assert.Fail($"Protomux oracle reported an error: {element.GetProperty("message").GetString()}\n{Stderr}");
                }
            }
        }
        catch (OperationCanceledException) when (!TestUtil.Ct.IsCancellationRequested)
        {
            Assert.Fail($"Timed out waiting for Protomux oracle event '{name}'.\n{Stderr}");
        }

        Assert.Fail($"Protomux oracle exited before event '{name}'.\n{Stderr}");
        return default;
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            _process.StandardInput.Close();
            using var exit = new CancellationTokenSource(TestUtil.Timeout);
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

    private static string? FindMissing()
    {
        if (InteropDirectory is null)
        {
            return "tests/interop was not found above the test output directory.";
        }

        var manifest = Path.Combine(PackageDirectory, "node_modules", "protomux", "package.json");
        if (!File.Exists(manifest))
        {
            return $"{manifest} is missing; run `npm ci --ignore-scripts` in tests/interop/protomux-{Version}.";
        }

        try
        {
            using var probe = Process.Start(new ProcessStartInfo(NodeExecutable, "--version") { RedirectStandardOutput = true, UseShellExecute = false });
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
            var candidate = Path.Combine(dir.FullName, "tests", "interop", "protomux-oracle.js");
            if (File.Exists(candidate))
            {
                return Path.GetDirectoryName(candidate);
            }
        }

        return null;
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
}
