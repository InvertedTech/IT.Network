using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using IT.Cryptography;
using IT.Identity;
using IT.Network.Security.Tls;

namespace IT.Network.Security.Tests;

/// <summary>
/// Interoperability against the OpenSSL 3.5+ command line as an independent test oracle (docs/03-security.md,
/// owner decision 2). Opt-in: set <c>ITNET_OPENSSL</c> to the openssl executable (default <c>openssl</c> on PATH); a
/// missing or older OpenSSL skips, unless <c>ITNET_REQUIRE_OPENSSL=1</c>, which fails instead.
/// </summary>
public sealed partial class OpenSslInteropTests : IDisposable
{
    private const int MlDsa87PublicKeyLength = 2592;
    private static readonly TimeSpan ProcessTimeout = TimeSpan.FromSeconds(30);

    private readonly IdentityKey _identity = IdentityKey.Generate();
    private readonly TlsSecureSessionProvider _provider = new();
    private readonly string _directory = Directory.CreateTempSubdirectory("itnet-openssl-").FullName;

    public OpenSslInteropTests()
    {
        s_timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        s_timeout.CancelAfter(TimeSpan.FromSeconds(60));
    }

    private static CancellationTokenSource s_timeout = new();

    private static CancellationToken Ct => s_timeout.Token;

    private static string OpenSsl => Environment.GetEnvironmentVariable("ITNET_OPENSSL") is { Length: > 0 } path ? path : "openssl";

    public void Dispose()
    {
        _identity.Dispose();
        s_timeout.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    [Fact]
    public async Task Provider_initiator_interoperates_with_openssl_server_including_key_update()
    {
        var oracle = await CreateOracleIdentityAsync();
        var port = FreePort();
        using var server = StartOpenSsl(
            "s_server", "-accept", port.ToString(), "-tls1_3", "-cert", oracle.Certificate, "-key", oracle.Key,
            "-verify", "1", "-groups", "SecP384r1MLKEM1024", "-sigalgs", "mldsa87", "-alpn", "itnet/1", "-naccept", "1", "-rev");
        await server.WaitForOutputAsync("ACCEPT");

        await using var session = await _provider.ConnectAsync(await ConnectAsync(port), _identity, oracle.PeerId, cancellationToken: Ct);
        Assert.Equal(oracle.PeerId, session.Peer.PeerId);
        Assert.Equal("SecP384r1MLKEM1024", session.Parameters.KeyExchangeGroup);

        Assert.Equal("olleh", await RoundTripLineAsync(session, "hello"));
        await session.UpdateKeysAsync(Ct);
        Assert.Equal("dlrow", await RoundTripLineAsync(session, "world"));
        Assert.True(session.KeyUpdatesSent >= 1);

        // OpenSSL answers update_requested with its own KeyUpdate before its next record.
        Assert.True(session.KeyUpdatesReceived >= 1);
    }

    [Fact]
    public async Task Openssl_client_interoperates_with_provider_responder_without_tickets()
    {
        var oracle = await CreateOracleIdentityAsync();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var client = StartOpenSsl(
            "s_client", "-connect", $"127.0.0.1:{port}", "-tls1_3", "-cert", oracle.Certificate, "-key", oracle.Key,
            "-groups", "SecP384r1MLKEM1024", "-sigalgs", "mldsa87", "-alpn", "itnet/1", "-msg");
        using var tcp = await listener.AcceptTcpClientAsync(Ct);
        await using var session = await _provider.AcceptAsync(tcp.GetStream(), _identity, cancellationToken: Ct);
        Assert.Equal(oracle.PeerId, session.Peer.PeerId);

        await client.WriteLineAsync("ping");
        var received = new byte[5];
        await session.ReadExactlyAsync(received, Ct);
        Assert.Equal("ping\n", Encoding.ASCII.GetString(received));

        // An s_client "K" command line sends KeyUpdate(update_requested); the next data proves both sides rekeyed.
        await client.WriteLineAsync("K");
        await client.WaitForOutputAsync("KEYUPDATE");
        await client.WriteLineAsync("again");
        received = new byte[6];
        await session.ReadExactlyAsync(received, Ct);
        Assert.Equal("again\n", Encoding.ASCII.GetString(received));
        Assert.True(session.KeyUpdatesReceived >= 1);

        await session.WriteAsync("pong\n"u8.ToArray(), Ct);
        await client.WaitForOutputAsync("pong");
        await session.DisposeAsync();
        await client.WaitForExitAsync();

        var output = client.Output;
        Assert.Contains("Negotiated TLS1.3 group: SecP384r1MLKEM1024", output);
        Assert.Contains("Peer signature type: mldsa87", output);
        Assert.Contains("ALPN protocol: itnet/1", output);
        Assert.Contains("KeyUpdate", output);

        // The -msg trace shows every handshake message; no NewSessionTicket means no resumption and therefore no 0-RTT.
        Assert.Contains("Finished", output);
        Assert.DoesNotContain("NewSessionTicket", output);
    }

    [Theory]
    [InlineData("-groups", "X25519MLKEM768")]
    [InlineData("-groups", "X25519:secp384r1")]
    [InlineData("-tls1_2", null)]
    public async Task Provider_responder_rejects_downgraded_openssl_clients(string option, string? value)
    {
        var oracle = await CreateOracleIdentityAsync();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        string[] args = ["s_client", "-connect", $"127.0.0.1:{port}", "-cert", oracle.Certificate, "-key", oracle.Key, option];
        using var client = StartOpenSsl(value is null ? args : [.. args, value]);
        using var tcp = await listener.AcceptTcpClientAsync(Ct);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.AcceptAsync(tcp.GetStream(), _identity, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
    }

    [Fact]
    public async Task Provider_initiator_rejects_openssl_server_without_the_hybrid_group()
    {
        var oracle = await CreateOracleIdentityAsync();
        var port = FreePort();
        using var server = StartOpenSsl(
            "s_server", "-accept", port.ToString(), "-tls1_3", "-cert", oracle.Certificate, "-key", oracle.Key,
            "-verify", "1", "-groups", "X25519MLKEM768", "-naccept", "1", "-rev");
        await server.WaitForOutputAsync("ACCEPT");

        var ex = await Assert.ThrowsAsync<SecureSessionException>(
            async () => await _provider.ConnectAsync(await ConnectAsync(port), _identity, oracle.PeerId, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
    }

    [Fact]
    public async Task Provider_initiator_rejects_an_openssl_server_with_an_unexpected_identity()
    {
        var oracle = await CreateOracleIdentityAsync();
        using var expected = IdentityKey.Generate();
        var port = FreePort();
        using var server = StartOpenSsl(
            "s_server", "-accept", port.ToString(), "-tls1_3", "-cert", oracle.Certificate, "-key", oracle.Key,
            "-verify", "1", "-groups", "SecP384r1MLKEM1024", "-naccept", "1", "-rev");
        await server.WaitForOutputAsync("ACCEPT");

        var ex = await Assert.ThrowsAsync<SecureSessionException>(
            async () => await _provider.ConnectAsync(await ConnectAsync(port), _identity, expected.PeerId, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.PeerIdentityMismatch, ex.Error);
    }

    private async Task<(string Key, string Certificate, PeerId PeerId)> CreateOracleIdentityAsync()
    {
        RequireOpenSsl();
        var name = Guid.NewGuid().ToString("N");
        var key = Path.Combine(_directory, name + ".key");
        var certificate = Path.Combine(_directory, name + ".crt");
        var spki = Path.Combine(_directory, name + ".spki");
        await RunAsync("genpkey", "-algorithm", "ML-DSA-87", "-out", key);
        await RunAsync("req", "-x509", "-key", key, "-out", certificate, "-subj", "/CN=openssl-oracle", "-days", "1");
        await RunAsync("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", spki);
        var der = await File.ReadAllBytesAsync(spki, Ct);
        Assert.True(der.Length > MlDsa87PublicKeyLength);
        var peer = PeerId.FromPublicKey(IdentitySuite.MLDsa87Sha512, der.AsSpan(der.Length - MlDsa87PublicKeyLength));
        return (key, certificate, peer);
    }

    private static void RequireOpenSsl()
    {
        var reason = FindMissingOpenSsl();
        if (reason is null)
        {
            return;
        }

        if (string.Equals(Environment.GetEnvironmentVariable("ITNET_REQUIRE_OPENSSL"), "1", StringComparison.Ordinal))
        {
            Assert.Fail($"ITNET_REQUIRE_OPENSSL=1 but OpenSSL 3.5+ is unavailable: {reason}");
        }

        Assert.Skip($"OpenSSL 3.5+ oracle unavailable: {reason}");
    }

    private static string? FindMissingOpenSsl()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo(OpenSsl, "version") { RedirectStandardOutput = true, UseShellExecute = false })!;
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            var match = VersionPattern().Match(output);
            if (!match.Success)
            {
                return $"unrecognized version output '{output.Trim()}'";
            }

            var version = new Version(int.Parse(match.Groups[1].Value), int.Parse(match.Groups[2].Value));
            return version >= new Version(3, 5) ? null : $"found {output.Trim()}";
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return $"'{OpenSsl}' could not be started ({ex.Message})";
        }
    }

    private static async Task RunAsync(params string[] args)
    {
        using var process = StartOpenSsl(args);
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, $"openssl {string.Join(' ', args)} failed: {process.Output}");
    }

    private static OpenSslProcess StartOpenSsl(params string[] args) => new(OpenSsl, args);

    private static int FreePort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        return ((IPEndPoint)probe.LocalEndpoint).Port;
    }

    private static async Task<NetworkStream> ConnectAsync(int port)
    {
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, Ct);
        return client.GetStream(ownsSocket: true);
    }

    private static async Task<string> RoundTripLineAsync(SecureSession session, string line)
    {
        await session.WriteAsync(Encoding.ASCII.GetBytes(line + "\n"), Ct);
        var reply = new List<byte>();
        var buffer = new byte[1];
        while (true)
        {
            await session.ReadExactlyAsync(buffer, Ct);
            if (buffer[0] == (byte)'\n')
            {
                return Encoding.ASCII.GetString([.. reply]).TrimEnd('\r');
            }

            reply.Add(buffer[0]);
        }
    }

    [GeneratedRegex(@"OpenSSL (\d+)\.(\d+)")]
    private static partial Regex VersionPattern();

    private sealed class OpenSslProcess : IDisposable
    {
        private readonly Process _process;
        private readonly StringBuilder _output = new();
        private readonly Lock _sync = new();

        public OpenSslProcess(string executable, string[] args)
        {
            var start = new ProcessStartInfo(executable)
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            foreach (var arg in args)
            {
                start.ArgumentList.Add(arg);
            }

            _process = new Process { StartInfo = start };
            _process.OutputDataReceived += (_, e) => Append(e.Data);
            _process.ErrorDataReceived += (_, e) => Append(e.Data);
            _process.Start();
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
        }

        public string Output
        {
            get
            {
                lock (_sync)
                {
                    return _output.ToString();
                }
            }
        }

        public int ExitCode => _process.ExitCode;

        public async Task WriteLineAsync(string line)
        {
            await _process.StandardInput.WriteAsync(line + "\n");
            await _process.StandardInput.FlushAsync(Ct);
        }

        public async Task WaitForOutputAsync(string text)
        {
            var deadline = Stopwatch.StartNew();
            while (!Output.Contains(text, StringComparison.Ordinal))
            {
                if (deadline.Elapsed > ProcessTimeout || _process.HasExited)
                {
                    await Task.Delay(200, Ct);
                    Assert.True(Output.Contains(text, StringComparison.Ordinal), $"openssl did not print '{text}'. Output:\n{Output}");
                    return;
                }

                await Task.Delay(50, Ct);
            }
        }

        public async Task WaitForExitAsync()
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
            timeout.CancelAfter(ProcessTimeout);
            await _process.WaitForExitAsync(timeout.Token);
            _process.WaitForExit();
        }

        public void Dispose()
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit();
                }
            }
            catch (InvalidOperationException)
            {
            }

            _process.Dispose();
        }

        private void Append(string? line)
        {
            if (line is null)
            {
                return;
            }

            lock (_sync)
            {
                _output.AppendLine(line);
            }
        }
    }
}
