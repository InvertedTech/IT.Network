using System.Security.Cryptography;
using IT.Identity;
using IT.Network.Security.Tls;

namespace IT.Network.Security.Tests;

public sealed class RekeyAndAdmissionTests : IDisposable
{
    private readonly IdentityKey _client = IdentityKey.Generate();
    private readonly IdentityKey _server = IdentityKey.Generate();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _client.Dispose();
        _server.Dispose();
    }

    [Fact]
    public async Task Byte_threshold_triggers_key_updates_that_the_peer_applies()
    {
        var options = new SecureSessionOptions { SymmetricRekeyBytes = 64 * 1024 };
        var (client, server) = await PairAsync(new TlsSecureSessionProvider(), options);
        await using (client)
        await using (server)
        {
            var payload = RandomNumberGenerator.GetBytes(1024 * 1024);
            var write = client.WriteAsync(payload, Ct).AsTask();
            var received = new byte[payload.Length];
            await server.ReadExactlyAsync(received, Ct);
            await write;
            Assert.Equal(payload, received);

            // 64 chunks of 16 KiB with a 64 KiB threshold: an update before chunks 5, 9, ..., 61.
            Assert.Equal(15, client.KeyUpdatesSent);
            Assert.Equal(client.KeyUpdatesSent, server.KeyUpdatesReceived);

            // Each update requested the peer to update too; it answers before its next data.
            await server.WriteAsync("pong"u8.ToArray(), Ct);
            var pong = new byte[4];
            await client.ReadExactlyAsync(pong, Ct);
            Assert.Equal("pong"u8.ToArray(), pong);
            Assert.Equal(1, server.KeyUpdatesSent);
            Assert.Equal(1, client.KeyUpdatesReceived);
        }
    }

    [Fact]
    public async Task Interval_triggers_a_key_update_only_when_data_was_sent_under_the_current_keys()
    {
        var time = new ManualTimeProvider();
        var options = new SecureSessionOptions { SymmetricRekeyInterval = TimeSpan.FromMinutes(1) };
        var (client, server) = await PairAsync(new TlsSecureSessionProvider(timeProvider: time), options);
        await using (client)
        await using (server)
        {
            time.Advance(TimeSpan.FromMinutes(5));
            await ExchangeAsync(client, server);
            Assert.Equal(0, client.KeyUpdatesSent);

            time.Advance(TimeSpan.FromMinutes(1));
            await ExchangeAsync(client, server);
            Assert.Equal(1, client.KeyUpdatesSent);
            Assert.Equal(1, server.KeyUpdatesReceived);

            await ExchangeAsync(client, server);
            Assert.Equal(1, client.KeyUpdatesSent);
        }
    }

    [Fact]
    public async Task Manual_key_update_keeps_both_directions_working()
    {
        var (client, server) = await PairAsync(new TlsSecureSessionProvider(), SecureSessionOptions.Default);
        await using (client)
        await using (server)
        {
            await client.UpdateKeysAsync(Ct);
            await server.UpdateKeysAsync(Ct);
            await ExchangeAsync(client, server);
            await ExchangeAsync(server, client);
            Assert.True(client.KeyUpdatesSent >= 1);
            Assert.True(server.KeyUpdatesSent >= 1);
            Assert.True(client.KeyUpdatesReceived >= 1);
            Assert.True(server.KeyUpdatesReceived >= 1);

            await client.DisposeAsync();
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await client.UpdateKeysAsync(Ct));
        }
    }

    [Fact]
    public void Rekey_and_limit_options_are_validated()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new SecureSessionOptions { SymmetricRekeyBytes = (16L << 30) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new SecureSessionOptions { SymmetricRekeyBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new SecureSessionOptions { SymmetricRekeyInterval = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new TlsSecureSessionProvider(new HandshakeLimits { MaxInboundHandshakesPerSecond = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TlsSecureSessionProvider(new HandshakeLimits { MaxTrackedEndpoints = 0 }));
    }

    [Fact]
    public async Task Global_inbound_rate_limit_refuses_before_handshaking()
    {
        var time = new ManualTimeProvider();
        var provider = new TlsSecureSessionProvider(new HandshakeLimits { MaxInboundHandshakesPerSecond = 2 }, time);
        await AdmittedAsync(provider, null);
        await AdmittedAsync(provider, null);
        Assert.Equal(SecureSessionError.RateLimited, await RefusedAsync(provider, null));

        time.Advance(TimeSpan.FromMilliseconds(500));
        await AdmittedAsync(provider, null);
        Assert.Equal(SecureSessionError.RateLimited, await RefusedAsync(provider, null));

        // Outbound handshakes are not subject to the inbound rate.
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = new TlsSecureSessionProvider().AcceptAsync(s, _server, cancellationToken: Ct);
        await using var session = await provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);
        await using var server = await accept;
    }

    [Fact]
    public async Task Per_endpoint_rate_limit_uses_a_one_minute_window()
    {
        var time = new ManualTimeProvider();
        var provider = new TlsSecureSessionProvider(new HandshakeLimits { MaxEndpointHandshakesPerMinute = 2 }, time);
        await AdmittedAsync(provider, "a");
        await AdmittedAsync(provider, "a");
        Assert.Equal(SecureSessionError.RateLimited, await RefusedAsync(provider, "a"));
        await AdmittedAsync(provider, "b");

        time.Advance(TimeSpan.FromMinutes(1));
        await AdmittedAsync(provider, "a");
    }

    [Fact]
    public async Task Consecutive_failures_block_an_endpoint_temporarily()
    {
        var time = new ManualTimeProvider();
        var provider = new TlsSecureSessionProvider(new HandshakeLimits { EndpointFailuresBeforeBlock = 2, EndpointBlockDuration = TimeSpan.FromMinutes(5) }, time);

        // A success resets the failure count.
        await FailedAsync(provider, "x");
        await SucceededAsync(provider, "x");
        await FailedAsync(provider, "x");
        await SucceededAsync(provider, "x");

        await FailedAsync(provider, "x");
        await FailedAsync(provider, "x");
        Assert.Equal(SecureSessionError.EndpointBlocked, await RefusedAsync(provider, "x"));
        await SucceededAsync(provider, "y");

        time.Advance(TimeSpan.FromMinutes(5));
        await SucceededAsync(provider, "x");
    }

    [Fact]
    public async Task Rejection_by_the_trust_provider_counts_as_a_failure_but_caller_cancellation_does_not()
    {
        var provider = new TlsSecureSessionProvider(new HandshakeLimits { EndpointFailuresBeforeBlock = 1 });
        await AdmittedAsync(provider, "z");
        await AdmittedAsync(provider, "z");
        await SucceededAsync(provider, "z");

        var (c, s) = await Loopback.CreatePairAsync();
        var options = new SecureSessionOptions { RemoteEndpoint = "z", TrustProvider = new IT.Identity.Trust.BlocklistTrustProvider([_client.PeerId]) };
        var accept = provider.AcceptAsync(s, _server, options, Ct);
        var connect = provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);
        Assert.Equal(SecureSessionError.PeerRejected, (await Assert.ThrowsAsync<SecureSessionException>(() => accept)).Error);
        await Assert.ThrowsAnyAsync<IOException>(async () =>
        {
            await using var session = await connect;
            await session.ReadExactlyAsync(new byte[1], Ct);
        });

        Assert.Equal(SecureSessionError.EndpointBlocked, await RefusedAsync(provider, "z"));
    }

    [Fact]
    public async Task Endpoint_tracking_is_bounded_and_fails_closed_until_entries_expire()
    {
        var time = new ManualTimeProvider();
        var provider = new TlsSecureSessionProvider(new HandshakeLimits { MaxTrackedEndpoints = 2, EndpointBlockDuration = TimeSpan.FromMinutes(5) }, time);
        await AdmittedAsync(provider, "e1");
        await AdmittedAsync(provider, "e2");
        Assert.Equal(SecureSessionError.RateLimited, await RefusedAsync(provider, "e3"));
        await AdmittedAsync(provider, "e1");

        time.Advance(TimeSpan.FromMinutes(5));
        await AdmittedAsync(provider, "e3");
        Assert.True(provider.TrackedEndpoints <= 2);
    }

    private async Task<(SecureSession Client, SecureSession Server)> PairAsync(TlsSecureSessionProvider provider, SecureSessionOptions options)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = provider.AcceptAsync(s, _server, options, Ct);
        var client = await provider.ConnectAsync(c, _client, _server.PeerId, options, Ct);
        return (client, await accept);
    }

    private static async Task ExchangeAsync(SecureSession from, SecureSession to)
    {
        await from.WriteAsync("x"u8.ToArray(), Ct);
        var buffer = new byte[1];
        await to.ReadExactlyAsync(buffer, Ct);
    }

    // Admitted: the handshake starts, then the caller cancels it, which does not count as a peer failure.
    private async Task AdmittedAsync(TlsSecureSessionProvider provider, string? endpoint)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        using (c)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => provider.AcceptAsync(s, _server, new SecureSessionOptions { RemoteEndpoint = endpoint }, new CancellationToken(true)));
        }
    }

    private async Task<SecureSessionError> RefusedAsync(TlsSecureSessionProvider provider, string? endpoint)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        using (c)
        {
            var ex = await Assert.ThrowsAsync<SecureSessionException>(
                () => provider.AcceptAsync(s, _server, new SecureSessionOptions { RemoteEndpoint = endpoint }, Ct));

            // Refused before any protocol processing: the transport is closed without a server flight.
            Assert.Equal(0, await c.ReadAsync(new byte[1], Ct));
            return ex.Error;
        }
    }

    private async Task FailedAsync(TlsSecureSessionProvider provider, string endpoint)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = provider.AcceptAsync(s, _server, new SecureSessionOptions { RemoteEndpoint = endpoint }, Ct);
        c.Dispose();
        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.HandshakeFailed, ex.Error);
    }

    private async Task SucceededAsync(TlsSecureSessionProvider provider, string endpoint)
    {
        var (client, server) = await PairAsync(provider, new SecureSessionOptions { RemoteEndpoint = endpoint });
        await client.DisposeAsync();
        await server.DisposeAsync();
    }
}

internal sealed class ManualTimeProvider : TimeProvider
{
    private long _ticks = TimeSpan.TicksPerDay;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => Interlocked.Read(ref _ticks);

    public override DateTimeOffset GetUtcNow() => new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).AddTicks(Interlocked.Read(ref _ticks));

    public void Advance(TimeSpan duration) => Interlocked.Add(ref _ticks, duration.Ticks);
}
