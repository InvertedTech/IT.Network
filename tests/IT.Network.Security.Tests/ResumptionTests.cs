using System.Security.Cryptography;
using IT.Identity;
using IT.Identity.Trust;
using IT.Network.Security.Tls;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace IT.Network.Security.Tests;

public sealed class ResumptionTests : IDisposable
{
    private static readonly byte[] Context = [1, 2, 3, 4];

    private readonly IdentityKey _client = IdentityKey.Generate();
    private readonly IdentityKey _server = IdentityKey.Generate();
    private readonly TlsSecureSessionProvider _provider = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _initial?.Dispose();
        _client.Dispose();
        _server.Dispose();
    }

    [Fact]
    public async Task Resumption_runs_a_fresh_hybrid_psk_handshake_without_certificates()
    {
        var store = new ResumptionTicketStore();
        var (encoded, fullClientBytes) = await IssueAsync(store);
        Assert.Equal(1, store.Count);

        var (c, s) = await Loopback.CreatePairAsync();
        var recorder = new RecordingStream(c);
        var accept = _provider.AcceptAsync(s, _server, new SecureSessionOptions { ResumptionTickets = store }, Ct);
        await using var client = await _provider.ResumeAsync(recorder, _client, Decode(encoded, out _), cancellationToken: Ct);
        await using var server = await accept;

        Assert.True(client.IsResumed);
        Assert.True(server.IsResumed);
        Assert.Equal(_server.PeerId, client.Peer.PeerId);
        Assert.Equal(_client.PeerId, server.Peer.PeerId);
        Assert.Equal(Context, server.ResumptionContext.ToArray());
        Assert.Equal(0, store.Count);
        foreach (var p in new[] { client.Parameters, server.Parameters })
        {
            Assert.Equal("SecP384r1MLKEM1024", p.KeyExchangeGroup);
            Assert.Equal("TLS_AES_256_GCM_SHA384", p.CipherSuite);
            Assert.Equal("external-psk (psk_dhe_ke)", p.SignatureScheme);
        }

        // The resumed client sends its hybrid key share but no ML-DSA-87 certificate or signature (several KiB each).
        var resumedClientBytes = recorder.Written.Length;
        Assert.True(resumedClientBytes < fullClientBytes - 7000, $"resumed {resumedClientBytes} vs full {fullClientBytes}");

        var payload = RandomNumberGenerator.GetBytes(50_000);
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
    }

    [Fact]
    public async Task Replayed_ticket_is_rejected()
    {
        var store = new ResumptionTicketStore();
        var (encoded, _) = await IssueAsync(store);
        await ResumeAndDisposeAsync(store, Decode(encoded, out _));

        // A copy of the same ticket (as an eavesdropper on the client's memory might hold) cannot be presented again.
        var (clientEx, serverEx) = await ResumeExpectingFailureAsync(store, Decode(encoded, out _));
        Assert.Equal(SecureSessionError.ResumptionRejected, clientEx.Error);
        Assert.NotNull(serverEx);
    }

    [Fact]
    public async Task Ticket_object_is_single_use_on_the_client()
    {
        var store = new ResumptionTicketStore();
        var (encoded, _) = await IssueAsync(store);
        var ticket = Decode(encoded, out _);
        await ResumeAndDisposeAsync(store, ticket);
        Assert.True(ticket.IsConsumed);

        var (c, s) = await Loopback.CreatePairAsync();
        await using var serverStream = s;
        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.ResumeAsync(c, _client, ticket, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.ResumptionRejected, ex.Error);
    }

    [Fact]
    public async Task Ticket_expired_at_the_responder_is_rejected()
    {
        var time = new ManualTimeProvider();
        var store = new ResumptionTicketStore(TimeSpan.FromMinutes(5), timeProvider: time);
        var (encoded, _) = await IssueAsync(store);
        time.Advance(TimeSpan.FromMinutes(5));

        var (clientEx, serverEx) = await ResumeExpectingFailureAsync(store, Decode(encoded, out _));
        Assert.Equal(SecureSessionError.ResumptionRejected, clientEx.Error);
        Assert.NotNull(serverEx);
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task Ticket_expired_at_the_client_is_not_sent()
    {
        var store = new ResumptionTicketStore();
        var (encoded, _) = await IssueAsync(store);
        var time = new ManualTimeProvider();
        var ticket = Decode(encoded, out var session, time);
        Assert.Equal(time.GetUtcNow() + TimeSpan.FromMinutes(5), ticket.ExpiresAt);
        time.Advance(TimeSpan.FromMinutes(5));

        var provider = new TlsSecureSessionProvider(timeProvider: time);
        var (c, s) = await Loopback.CreatePairAsync();
        await using var _ = s;
        var ex = await Assert.ThrowsAsync<SecureSessionException>(() => provider.ResumeAsync(c, _client, ticket, cancellationToken: Ct));
        Assert.Equal(SecureSessionError.ResumptionRejected, ex.Error);
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public async Task Tampered_ticket_key_fails_the_binder_check()
    {
        var store = new ResumptionTicketStore();
        var (encoded, _) = await IssueAsync(store);
        encoded[1 + ResumptionTicket.IdentityLength] ^= 1;

        var (clientEx, serverEx) = await ResumeExpectingFailureAsync(store, Decode(encoded, out _));
        Assert.Equal(SecureSessionError.HandshakeFailed, clientEx.Error);
        Assert.Contains("decrypt_error", clientEx.Message, StringComparison.Ordinal);
        Assert.NotNull(serverEx);
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task Ticket_is_rejected_by_another_responder_or_without_a_store()
    {
        var store = new ResumptionTicketStore();
        var (encoded, _) = await IssueAsync(store);

        var (clientEx, _) = await ResumeExpectingFailureAsync(new ResumptionTicketStore(), Decode(encoded, out _));
        Assert.Equal(SecureSessionError.ResumptionRejected, clientEx.Error);
        (clientEx, _) = await ResumeExpectingFailureAsync(null, Decode(encoded, out _));
        Assert.Equal(SecureSessionError.ResumptionRejected, clientEx.Error);
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public async Task Trust_is_evaluated_again_on_resumption()
    {
        var store = new ResumptionTicketStore();
        var (encoded, _) = await IssueAsync(store);
        var reject = PeerTrustProviders.FromDelegate((_, _) => ValueTask.FromResult(PeerTrustResult.Rejected("blocked")));

        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, new SecureSessionOptions { ResumptionTickets = store, TrustProvider = reject }, Ct);
        var clientTask = _provider.ResumeAsync(c, _client, Decode(encoded, out _), cancellationToken: Ct);
        var serverEx = await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        Assert.Equal(SecureSessionError.PeerRejected, serverEx.Error);
        try
        {
            await using var client = await clientTask;
            await Assert.ThrowsAnyAsync<IOException>(async () => await client.ReadExactlyAsync(new byte[1], Ct));
        }
        catch (SecureSessionException)
        {
        }
    }

    [Fact]
    public async Task Psk_ke_only_offer_is_never_selected()
    {
        var store = new ResumptionTicketStore();
        var (encoded, _) = await IssueAsync(store);

        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, new SecureSessionOptions { ResumptionTickets = store }, Ct);
        var client = new PskKeOnlyClient(encoded.AsSpan(1, ResumptionTicket.IdentityLength).ToArray(), encoded.AsSpan(1 + ResumptionTicket.IdentityLength, ResumptionTicket.KeyLength).ToArray());
        var run = Task.Run(() => new TlsClientProtocol(c).Connect(client), Ct);

        // The server never considers the PSK (BouncyCastle selects only psk_dhe_ke), demands a certificate and fails.
        await Assert.ThrowsAsync<SecureSessionException>(() => accept);
        try
        {
            await run;
        }
        catch (IOException)
        {
            // The TLS 1.3 client can finish before the server's certificate_required alert arrives.
        }

        Assert.False(client.SelectedPsk);
        Assert.Equal(1, store.Count);
        await c.DisposeAsync();
    }

    [Fact]
    public async Task Store_bounds_outstanding_tickets_and_revokes_by_context()
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        await using var client = await _provider.ConnectAsync(c, _client, _server.PeerId, cancellationToken: Ct);
        await using var server = await accept;

        var store = new ResumptionTicketStore(maxTickets: 2);
        store.Issue(server, [1]);
        store.Issue(server, [2]);
        store.Issue(server, [2]);
        Assert.Equal(2, store.Count);
        Assert.Equal(2, store.Revoke([2]));
        Assert.Equal(0, store.Count);
        Assert.Throws<ArgumentException>(() => store.Issue(client, [1]));
        Assert.Throws<ArgumentException>(() => store.Issue(server, new byte[ResumptionTicketStore.MaxContextBytes + 1]));
        Assert.Throws<ArgumentException>(() => ResumptionTicket.Decode(store.Issue(server, []), server));
        Assert.Throws<FormatException>(() => ResumptionTicket.Decode(new byte[ResumptionTicket.EncodedLength], client));
    }

    // Establishes a full session, issues a ticket over it and returns the encoding and the client's handshake bytes.
    private async Task<(byte[] Encoded, int ClientHandshakeBytes)> IssueAsync(ResumptionTicketStore store)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var recorder = new RecordingStream(c);
        var accept = _provider.AcceptAsync(s, _server, cancellationToken: Ct);
        _initial = await _provider.ConnectAsync(recorder, _client, _server.PeerId, cancellationToken: Ct);
        await using var server = await accept;
        var bytes = recorder.Written.Length;

        var encoded = store.Issue(server, Context);
        await server.WriteAsync(encoded, Ct);
        var received = new byte[ResumptionTicket.EncodedLength];
        await _initial.ReadExactlyAsync(received, Ct);
        return (received, bytes);
    }

    private SecureSession? _initial;

    private ResumptionTicket Decode(byte[] encoded, out SecureSession session, TimeProvider? time = null)
    {
        session = _initial!;
        return ResumptionTicket.Decode(encoded, session, time);
    }

    private async Task ResumeAndDisposeAsync(ResumptionTicketStore store, ResumptionTicket ticket)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, new SecureSessionOptions { ResumptionTickets = store }, Ct);
        await using var client = await _provider.ResumeAsync(c, _client, ticket, cancellationToken: Ct);
        await using var server = await accept;
        Assert.True(server.IsResumed);
    }

    private async Task<(SecureSessionException Client, SecureSessionException? Server)> ResumeExpectingFailureAsync(ResumptionTicketStore? store, ResumptionTicket ticket)
    {
        var (c, s) = await Loopback.CreatePairAsync();
        var accept = _provider.AcceptAsync(s, _server, new SecureSessionOptions { ResumptionTickets = store }, Ct);
        var clientEx = await Assert.ThrowsAsync<SecureSessionException>(() => _provider.ResumeAsync(c, _client, ticket, cancellationToken: Ct));
        SecureSessionException? serverEx = null;
        try
        {
            await (await accept).DisposeAsync();
        }
        catch (SecureSessionException ex)
        {
            serverEx = ex;
        }

        return (clientEx, serverEx);
    }

    private sealed class PskKeOnlyClient(byte[] identity, byte[] key) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
    {
        public bool SelectedPsk { get; private set; }

        protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

        protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) => TlsSuite.Groups;

        protected override int[] GetSupportedCipherSuites() => TlsSuite.CipherSuites;

        protected override IList<ProtocolName> GetProtocolNames() => [TlsSuite.ApplicationProtocol];

        protected override IList<SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms() => [TlsSuite.MLDsa87];

        public override IList<TlsPskExternal> GetExternalPsks() => [new BasicTlsPskExternal(identity, Crypto.CreateSecret(key), PrfAlgorithm.tls13_hkdf_sha384)];

        public override short[] GetPskKeyExchangeModes() => [PskKeyExchangeMode.psk_ke];

        public override void NotifySelectedPsk(TlsPsk? selectedPsk) => SelectedPsk = selectedPsk is not null;

        public override TlsAuthentication GetAuthentication() => new Authentication();

        private sealed class Authentication : TlsAuthentication
        {
            public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
            {
            }

            public TlsCredentials? GetClientCredentials(CertificateRequest certificateRequest) => null;
        }
    }
}
