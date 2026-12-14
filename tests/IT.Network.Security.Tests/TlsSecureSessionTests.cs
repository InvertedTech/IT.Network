using System.Net.Sockets;
using System.Security.Cryptography;
using IT.Identity;
using IT.Identity.Trust;
using IT.Network.Security.Tls;
using Org.BouncyCastle.Tls;

namespace IT.Network.Security.Tests;

public sealed class TlsSecureSessionTests : IDisposable
{
    private readonly IdentityKey _client = IdentityKey.Generate();
    private readonly IdentityKey _server = IdentityKey.Generate();
    private readonly TlsSecureSessionProvider _provider = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _client.Dispose();
        _server.Dispose();
    }

    [Fact]
    public async Task Mutual_authentication_negotiates_the_hybrid_suite_and_carries_data()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, new SecureSessionOptions { ContactName = "alias" }, Ct);
        await using var client = await _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);
        await using var server = await accept;

        Assert.Equal(_server.PeerId, client.Peer.PeerId);
        Assert.Equal(_client.PeerId, server.Peer.PeerId);
        Assert.Equal(_client.PublicKey, server.Peer.Identity);
        Assert.Equal("alias", server.Peer.ContactName);
        Assert.True(client.IsInitiator);
        Assert.False(server.IsInitiator);
        Assert.Equal(TrustLevel.Untrusted, server.Trust.Level);
        foreach (var p in new[] { client.Parameters, server.Parameters })
        {
            Assert.Equal(new SecureSessionParameters("BouncyCastle TLS 1.3", "TLS 1.3", "itnet/1", "TLS_AES_256_GCM_SHA384", "SecP384r1MLKEM1024", "mldsa87"), p);
        }

        var payload = RandomNumberGenerator.GetBytes(200_000);
        var echo = Task.Run(async () =>
        {
            var buffer = new byte[payload.Length];
            await server.ReadExactlyAsync(buffer, Ct);
            await server.WriteAsync(buffer, Ct);
        }, Ct);
        await client.WriteAsync(payload, Ct);
        var received = new byte[payload.Length];
        await client.ReadExactlyAsync(received, Ct);
        await echo;
        Assert.Equal(payload, received);

        await client.DisposeAsync();
        Assert.Equal(0, await server.ReadAsync(new byte[1], Ct));
    }

    [Fact]
    public async Task Initiator_rejects_a_responder_with_the_wrong_identity()
    {
        using var other = IdentityKey.Generate();
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.ConnectAsync(c, _client, other.PeerId, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.PeerIdentityMismatch, ex.Error);

        // The responder never learns the initiator's identity: it fails on the alert before a client certificate.
        var serverEx = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.HandshakeFailed, serverEx.Error);
        Assert.Contains("bad_certificate", serverEx.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unpinned_initiator_authenticates_any_identity_and_applies_trust()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        await using (var client = await _provider.ConnectToAnyPeerAsync(c, _client, cancellationToken: Ct))
        await using (var server = await accept)
        {
            Assert.Equal(_server.PeerId, client.Peer.PeerId);
            Assert.True(client.IsInitiator);
            Assert.Equal(_client.PeerId, server.Peer.PeerId);
        }

        // Only the trust provider decides: a rejecting provider fails the unpinned handshake.
        (c, s) = await Loopback.CreatePairAsync();
        accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        var rejectAll = new SecureSessionOptions
        {
            TrustProvider = PeerTrustProviders.FromDelegate((_, _) => ValueTask.FromResult(PeerTrustResult.Rejected("not on the list"))),
        };
        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.ConnectToAnyPeerAsync(c, _client, rejectAll, Ct));
        Assert.Equal(SecureSessionError.PeerRejected, ex.Error);
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var server = await accept;
            Assert.Equal(0, await server.ReadAsync(new byte[1], Ct));
        });
    }

    [Fact]
    public async Task Unpinned_initiator_still_requires_the_hybrid_suite()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var server = CustomTlsServer.RunAsync(s, new CustomTlsServer([NamedGroup.X25519MLKEM768], _server));

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.ConnectToAnyPeerAsync(c, _client, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        await Assert.ThrowsAnyAsync<IOException>(() => server);
        s.Dispose();
    }

    [Theory]
    [InlineData(NamedGroup.X25519MLKEM768)]
    [InlineData(NamedGroup.SecP256r1MLKEM768)]
    [InlineData(NamedGroup.MLKEM1024)]
    [InlineData(NamedGroup.x25519)]
    [InlineData(NamedGroup.secp384r1)]
    public async Task Responder_rejects_clients_without_the_hybrid_group(int group)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        var client = CustomTlsClient.RunAsync(c, new CustomTlsClient([group], ProtocolVersion.TLSv13.Only(), _client));

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        await Assert.ThrowsAnyAsync<IOException>(() => client);
        c.Dispose();
    }

    [Fact]
    public async Task Responder_rejects_tls12()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        var client = CustomTlsClient.RunAsync(c, new CustomTlsClient([NamedGroup.SecP384r1MLKEM1024], ProtocolVersion.TLSv12.Only(), _client));

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        await Assert.ThrowsAnyAsync<IOException>(() => client);
        c.Dispose();
    }

    [Fact]
    public async Task Initiator_rejects_a_responder_without_the_hybrid_group()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var server = CustomTlsServer.RunAsync(s, new CustomTlsServer([NamedGroup.X25519MLKEM768], _server));

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        await Assert.ThrowsAnyAsync<IOException>(() => server);
        s.Dispose();
    }

    [Fact]
    public async Task Responder_requires_a_client_certificate()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        var client = CustomTlsClient.RunAsync(c, new CustomTlsClient([NamedGroup.SecP384r1MLKEM1024], ProtocolVersion.TLSv13.Only(), identity: null));

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.PeerIdentityMismatch, ex.Error);
        Assert.Contains("certificate_required", ex.InnerException?.Message, StringComparison.Ordinal);

        // A TLS 1.3 client completes before the server checks its certificate, so its own outcome varies.
        await Record.ExceptionAsync(() => client);
        c.Dispose();
    }

    [Fact]
    public async Task Raw_plaintext_cannot_enter_a_secure_session()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        await c.WriteAsync("GET / HTTP/1.1\r\nHost: legacy\r\n\r\n"u8.ToArray(), Ct);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        c.Dispose();
    }

    [Fact]
    public async Task Initiator_rejects_a_non_tls_responder()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var connect = _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);
        await s.ReadExactlyAsync(new byte[5], Ct);
        await s.WriteAsync(RandomNumberGenerator.GetBytes(64), Ct);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => connect);
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        s.Dispose();
    }

    [Fact]
    public async Task Truncated_handshake_fails()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        await c.WriteAsync(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00 }, Ct);
        c.Socket.Shutdown(SocketShutdown.Send);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        c.Dispose();
    }

    [Theory]
    [InlineData(0xFFFFFF, 256 * 1024, SecureSessionError.HandshakeFailed)] // BouncyCastle caps one handshake message at 32 KiB.
    [InlineData(0x007FFF, 16 * 1024, SecureSessionError.LimitExceeded)] // Under that cap, but over MaxHandshakeBytes.
    public async Task Oversized_handshake_is_refused(int claimedLength, int limit, SecureSessionError expected)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, new SecureSessionOptions { MaxHandshakeBytes = limit }, Ct);

        // A ClientHello header claiming claimedLength bytes, followed by maximum-size handshake records.
        var send = Task.Run(async () =>
        {
            try
            {
                var record = new byte[5 + 16384];
                record[0] = 0x16;
                record[1] = 0x03;
                record[2] = 0x03;
                record[3] = 0x40;
                record[5] = 0x01;
                record[6] = (byte)(claimedLength >> 16);
                record[7] = (byte)(claimedLength >> 8);
                record[8] = (byte)claimedLength;
                for (var i = 0; i < 4; i++)
                {
                    await c.WriteAsync(record, Ct);
                    record.AsSpan(5).Clear();
                }
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
                // The client stream is disposed below once the server has refused the handshake.
            }
        }, Ct);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(expected, ex.Error);
        c.Dispose();
        await send;
    }
    [Fact]
    public async Task Stalled_handshake_times_out()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var ex = await Assert.ThrowsAsync<SecureSessionException>(
            () => _provider.AcceptAsync(s, _server, new SecureSessionOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(200) }, Ct));
        Assert.Equal(SecureSessionError.HandshakeTimeout, ex.Error);
        c.Dispose();
    }

    [Fact]
    public async Task Concurrent_handshake_limit_is_enforced()
    {
        var provider = new TlsSecureSessionProvider(new HandshakeLimits { MaxConcurrentHandshakes = 1 });
        var (c1, s1) = await Loopback.CreatePairAsync();
        var (c2, s2) = await Loopback.CreatePairAsync();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var first = provider.AcceptAsync(s1, _server, cancellationToken: cts.Token);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => provider.AcceptAsync(s2, _server, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.TooManyHandshakes, ex.Error);

        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);

        // The slot is released after the first handshake ends.
        var (c3, s3) = await Loopback.CreatePairAsync();
        var accept = provider.AcceptAsync(s3, _server, cancellationToken: Ct);
        await using var client = await _provider.ConnectAsync(c3, _client, _server.PeerId, cancellationToken: Ct);
        await using var server = await accept;
        c1.Dispose();
        c2.Dispose();
    }

    [Fact]
    public async Task Trust_provider_can_reject_an_authenticated_peer()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var options = new SecureSessionOptions { TrustProvider = new BlocklistTrustProvider([_client.PeerId]) };
        var accept = _provider.AcceptAsync(s, _server, options, Ct);
        var connect = _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.PeerRejected, ex.Error);

        // TLS 1.3 completes on the initiator first. It must then see an error, never a clean end of stream.
        SecureSession? client = null;
        try
        {
            client = await connect;
        }
        catch (SecureSessionException)
        {
            return;
        }

        await using (client)
        {
            var readEx = await Assert.ThrowsAsync<SecureSessionException>(async () => await client.ReadExactlyAsync(new byte[1], Ct));
            Assert.Contains(readEx.Error, new[] { SecureSessionError.Truncated, SecureSessionError.SessionFailed });
        }
    }

    [Fact]
    public async Task Minimum_control_limit_accepts_full_size_records()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new SecureSessionOptions { MaxControlBytes = 64 * 1024 - 1 }.Validate());
        var options = new SecureSessionOptions { MaxControlBytes = 64 * 1024 };
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, options, Ct);
        await using var client = await _provider.ConnectAsync(c, _client, _server.PeerId, options, Ct);
        await using var server = await accept;

        var payload = RandomNumberGenerator.GetBytes(256 * 1024);
        var write = client.WriteAsync(payload, Ct).AsTask();
        var received = new byte[payload.Length];
        await server.ReadExactlyAsync(received, Ct);
        await write;
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task Replayed_initiator_flight_is_rejected()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var recorder = new RecordingStream(c);
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        await using (var client = await _provider.ConnectAsync(recorder, _client, _server.PeerId, cancellationToken: Ct))
        await using (var server = await accept)
        {
            await client.WriteAsync("secret"u8.ToArray(), Ct);
            await server.ReadExactlyAsync(new byte[6], Ct);
        }

        var (c2, s2) = await Loopback.CreatePairAsync();
        var replay = _provider.AcceptAsync(s2, _server, cancellationToken: Ct);
        try
        {
            await c2.WriteAsync(recorder.Written, Ct);
        }
        catch (IOException)
        {
        }

        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => replay);
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
        c2.Dispose();
    }

    [Fact]
    public async Task Transport_close_without_secure_close_is_reported_as_truncation()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        await using var client = await _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);
        await using var server = await accept;

        s.Socket.Shutdown(SocketShutdown.Send);
        var ex = await Assert.ThrowsAsync<SecureSessionException>(async () => await client.ReadExactlyAsync(new byte[1], Ct));
        Assert.Equal(SecureSessionError.Truncated, ex.Error);
    }

    [Fact]
    public async Task Tampered_record_fails_the_session()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        await using var client = await _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);
        await using var server = await accept;

        // Inject a well-formed application data record that was never encrypted under the session keys.
        var record = new byte[5 + 64];
        record[0] = 0x17;
        record[1] = 0x03;
        record[2] = 0x03;
        record[4] = 64;
        RandomNumberGenerator.Fill(record.AsSpan(5));
        await s.WriteAsync(record, Ct);

        var ex = await Assert.ThrowsAsync<SecureSessionException>(async () => await client.ReadExactlyAsync(new byte[1], Ct));
        Assert.Equal(SecureSessionError.SessionFailed, ex.Error);
        await Assert.ThrowsAsync<SecureSessionException>(async () => await client.WriteAsync(new byte[1], Ct));
    }
}
