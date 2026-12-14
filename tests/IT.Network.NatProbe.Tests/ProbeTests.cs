using System.Net;
using System.Net.Sockets;
using System.Text.Json;

using IT.HyperDHT;
using IT.HyperDHT.Native;

namespace IT.Network.NatProbe.Tests;

public sealed class ProbeOptionsTests
{
    private static readonly string Key = new('a', 64);

    [Fact]
    public void Connect_parses_private_network_options()
    {
        Assert.True(ProbeOptions.TryParse(["connect", "--bootstrap", "203.0.113.5:49737, 203.0.113.5:49738", "--key", Key, "--bytes", "4096", "--pings", "0", "--no-local", "--bind", "127.0.0.1"], out var options, out var error), error);
        Assert.Equal(ProbeCommand.Connect, options!.Command);
        Assert.Equal([IPEndPoint.Parse("203.0.113.5:49737"), IPEndPoint.Parse("203.0.113.5:49738")], options.Bootstrap);
        Assert.Equal(32, options.RemoteKey!.Length);
        Assert.Equal(4096, options.Bytes);
        Assert.Equal(0, options.Pings);
        Assert.False(options.LocalConnection);
        Assert.False(options.ShowAddresses);
        Assert.Equal(IPAddress.Loopback, options.BindAddress);
    }

    [Theory]
    [InlineData("")]
    [InlineData("probe")]
    [InlineData("listen")]
    [InlineData("listen --public --bootstrap 203.0.113.5:49737")]
    [InlineData("listen --bootstrap example.com:49737")]
    [InlineData("listen --bootstrap 203.0.113:49737")]
    [InlineData("listen --bootstrap 0.0.0.0:49737")]
    [InlineData("listen --bootstrap 203.0.113.5:0")]
    [InlineData("listen --bootstrap [::1]:49737")]
    [InlineData("listen --public --key aa")]
    [InlineData("connect --public")]
    [InlineData("connect --public --key zz")]
    [InlineData("connect --public --key aaaa --bytes 0")]
    [InlineData("listen --public --bind ::1")]
    [InlineData("listen --public --port")]
    [InlineData("listen --public --unknown 1")]
    public void Invalid_arguments_are_rejected(string commandLine)
    {
        Assert.False(ProbeOptions.TryParse(commandLine.Split(' ', StringSplitOptions.RemoveEmptyEntries), out var options, out var error));
        Assert.Null(options);
        Assert.False(string.IsNullOrEmpty(error));
    }

    [Theory]
    [InlineData("8.8.8.8", "public")]
    [InlineData("10.1.2.3", "private")]
    [InlineData("172.16.0.1", "private")]
    [InlineData("172.32.0.1", "public")]
    [InlineData("192.168.1.1", "private")]
    [InlineData("100.64.0.1", "cgnat")]
    [InlineData("100.128.0.1", "public")]
    [InlineData("127.0.0.1", "loopback")]
    [InlineData("169.254.1.1", "link-local")]
    [InlineData("::ffff:10.0.0.1", "private")]
    public void Addresses_are_reduced_to_their_class(string address, string expected)
    {
        Assert.Equal(expected, AddressRedaction.Classify(IPAddress.Parse(address)));
        Assert.Equal($"{expected}:49737", AddressRedaction.Describe(new IPEndPoint(IPAddress.Parse(address), 49737), showAddresses: false));
    }

    [Fact]
    public void Path_reports_the_counters_that_moved()
    {
        var before = new HyperDhtNodeStatistics(1, 0, 2, 0, 0, 0);
        Assert.Equal("unclassified", ProbeRunner.DescribePath(before, before));
        Assert.Equal("holepunch-random", ProbeRunner.DescribePath(before, before with { PunchesRandom = 1 }));
        Assert.Equal("open+relay", ProbeRunner.DescribePath(before, before with { PunchesOpen = 3, RelaySuccesses = 1 }));
    }
}

public sealed class ProbeEndToEndTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Connect_verifies_an_echoed_payload_through_a_listener()
    {
        RequireNativeOrSkip();
        var port = FreeLoopbackPort();
        var bootstrapArg = $"127.0.0.1:{port}";
        await using var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(new IPEndPoint(IPAddress.Loopback, port), cancellationToken: Ct).WaitAsync(Timeout, Ct);

        Assert.True(ProbeOptions.TryParse(["listen", "--bootstrap", bootstrapArg, "--bind", "127.0.0.1", "--duration", "60"], out var listenOptions, out var error), error);
        var listenOutput = new SignallingWriter("connection-closed");
        var listener = new ProbeRunner(listenOptions!, new JsonLineWriter(listenOutput));
        var key = new TaskCompletionSource<ReadOnlyMemory<byte>>(TaskCreationOptions.RunContinuationsAsynchronously);
        listener.Listening += k => key.TrySetResult(k.ToArray());
        using var stopListener = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var listening = Task.Run(() => listener.RunAsync(stopListener.Token), Ct);

        var keyHex = Convert.ToHexStringLower((await key.Task.WaitAsync(Timeout, Ct)).Span);
        Assert.True(ProbeOptions.TryParse(["connect", "--bootstrap", bootstrapArg, "--bind", "127.0.0.1", "--key", keyHex, "--bytes", "300000", "--pings", "3"], out var connectOptions, out error), error);
        var connectOutput = new StringWriter();
        var exit = await new ProbeRunner(connectOptions!, new JsonLineWriter(connectOutput)).RunAsync(Ct).WaitAsync(Timeout, Ct);

        var events = Parse(connectOutput.ToString());
        Assert.True(exit == ProbeRunner.ExitSuccess, connectOutput.ToString());
        Assert.Equal(["environment", "bootstrapped", "connected", "result"], events.Select(e => e.GetProperty("event").GetString()));
        var result = events[^1];
        Assert.True(result.GetProperty("ok").GetBoolean());
        Assert.True(result.GetProperty("echo").GetProperty("sha256Match").GetBoolean());
        Assert.Equal(300000, result.GetProperty("echo").GetProperty("bytesReceived").GetInt64());
        Assert.Equal(3, result.GetProperty("rttMs").GetProperty("samples").GetInt32());
        Assert.StartsWith("loopback:", events[2].GetProperty("remoteEndPoint").GetString(), StringComparison.Ordinal);

        await listenOutput.Signalled.WaitAsync(Timeout, Ct);
        await stopListener.CancelAsync();
        Assert.Equal(ProbeRunner.ExitSuccess, await listening.WaitAsync(Timeout, Ct));
        var listenEvents = Parse(listenOutput.ToString());
        var closed = Assert.Single(listenEvents, e => e.GetProperty("event").GetString() == "connection-closed");
        Assert.Equal(300000 + (3 * 32), closed.GetProperty("echoedBytes").GetInt64());
        Assert.Equal(JsonValueKind.Null, closed.GetProperty("error").ValueKind);
        Assert.DoesNotContain("127.0.0.1", listenOutput.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("127.0.0.1", connectOutput.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Connect_to_an_unknown_key_reports_the_native_error()
    {
        RequireNativeOrSkip();
        var port = FreeLoopbackPort();
        await using var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(new IPEndPoint(IPAddress.Loopback, port), cancellationToken: Ct).WaitAsync(Timeout, Ct);
        Assert.True(ProbeOptions.TryParse(["connect", "--bootstrap", $"127.0.0.1:{port}", "--bind", "127.0.0.1", "--key", new string('b', 64), "--timeout", "30"], out var options, out var error), error);
        var output = new StringWriter();

        var exit = await new ProbeRunner(options!, new JsonLineWriter(output)).RunAsync(Ct).WaitAsync(Timeout, Ct);

        Assert.Equal(ProbeRunner.ExitProbeFailed, exit);
        var result = Parse(output.ToString())[^1];
        Assert.Equal("result", result.GetProperty("event").GetString());
        Assert.False(result.GetProperty("ok").GetBoolean());
        Assert.Equal("connect", result.GetProperty("stage").GetString());
        Assert.Equal(-2, result.GetProperty("error").GetProperty("nativeCode").GetInt32());
    }

    /// <summary>Signals once a line with the given event has been written.</summary>
    private sealed class SignallingWriter(string eventName) : StringWriter
    {
        private readonly TaskCompletionSource _signalled = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Signalled => _signalled.Task;

        public override void WriteLine(string? value)
        {
            base.WriteLine(value);
            if (value is not null && value.Contains($"\"event\":\"{eventName}\"", StringComparison.Ordinal))
            {
                _signalled.TrySetResult();
            }
        }
    }

    private static List<JsonElement> Parse(string lines) =>
        [.. lines.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(static l => JsonDocument.Parse(l).RootElement.Clone())];

    private static void RequireNativeOrSkip()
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

    private static int FreeLoopbackPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }
}
