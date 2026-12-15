using IT.Identity;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;

namespace IT.Network.Security.Tls;

/// <summary>State shared by the restricted TLS client and server.</summary>
internal interface IPqTlsPeer
{
    TlsContext Context { get; }

    /// <summary>The authenticated peer identity once its certificate was accepted.</summary>
    IdentityPublicKey? PeerIdentity { get; }

    /// <summary>True if the handshake failed because the peer certificate or identity was unacceptable.</summary>
    bool IdentityRejected { get; }

    /// <summary>True if the handshake was authenticated by a resumption pre-shared key instead of certificates.</summary>
    bool Resumed { get; }
}

/// <summary>
/// TLS 1.3 client restricted to the approved suite. Early data and TLS session tickets are never used. Without a
/// resumption key the server certificate must carry a valid ML-DSA-87 identity and, when pinned, the expected peer's
/// key, checked before the client discloses its own certificate. With a resumption key (<paramref name="psk"/>) the
/// client offers only that external PSK in <c>psk_dhe_ke</c> mode and refuses any certificate handshake.
/// </summary>
internal sealed class PqTlsClient(TlsCrypto crypto, IdentityKey localIdentity, PeerId? expectedPeer, (byte[] Identity, byte[] Key)? psk = null) : DefaultTlsClient(crypto), IPqTlsPeer
{
    private readonly IdentityKey _localIdentity = localIdentity;
    private readonly PeerId? _expectedPeer = expectedPeer;

    public TlsContext Context => m_context;

    public IdentityPublicKey? PeerIdentity { get; private set; }

    public bool IdentityRejected { get; private set; }

    public bool Resumed { get; private set; }

    private bool IsResumption => psk is not null;

    public override TlsSession? GetSessionToResume() => null;

    public override IList<TlsPskExternal>? GetExternalPsks() =>
        psk is { } p ? [new BasicTlsPskExternal(p.Identity, Crypto.CreateSecret(p.Key), PrfAlgorithm.tls13_hkdf_sha384)] : null;

    // psk_ke (no key exchange) is never offered: a resumed session always runs the hybrid key exchange.
    public override short[] GetPskKeyExchangeModes() => [PskKeyExchangeMode.psk_dhe_ke];

    public override void NotifySelectedPsk(TlsPsk? selectedPsk)
    {
        base.NotifySelectedPsk(selectedPsk);
        if (selectedPsk is not null)
        {
            Resumed = true;
        }
    }

    public override TlsAuthentication GetAuthentication() => new Authentication(this);

    protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

    protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) => TlsSuite.Groups;

    protected override IList<SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms() => [TlsSuite.MLDsa87];

    protected override int[] GetSupportedCipherSuites() => TlsSuite.CipherSuites;

    protected override IList<ProtocolName> GetProtocolNames() => [TlsSuite.ApplicationProtocol];

    private sealed class Authentication(PqTlsClient owner) : TlsAuthentication
    {
        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
            // A resumption that the server answered with a certificate was refused; do not fall back to a full handshake.
            if (owner.IsResumption)
            {
                owner.IdentityRejected = true;
                throw new TlsFatalAlert(AlertDescription.handshake_failure);
            }

            var identity = IdentityCertificate.ReadPeerIdentity(serverCertificate?.Certificate);
            if (identity is null || (owner._expectedPeer is not null && !identity.PeerId.Equals(owner._expectedPeer)))
            {
                owner.IdentityRejected = true;
                throw new TlsFatalAlert(AlertDescription.bad_certificate);
            }

            owner.PeerIdentity = identity;
        }

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) =>
            IdentityTlsSigner.CreateCredentials(owner.m_context, owner._localIdentity, certificateRequest.GetCertificateRequestContext());
    }
}

/// <summary>
/// TLS 1.3 server restricted to the approved suite. A client certificate is mandatory unless the client resumes with an
/// outstanding ticket from <paramref name="tickets"/>, offered as an external PSK; BouncyCastle only selects PSKs in
/// <c>psk_dhe_ke</c> mode, so the hybrid key exchange always runs. TLS session tickets and early data are not supported.
/// </summary>
internal sealed class PqTlsServer(TlsCrypto crypto, IdentityKey localIdentity, ResumptionTicketStore? tickets = null) : DefaultTlsServer(crypto), IPqTlsPeer
{
    public TlsContext Context => m_context;

    public IdentityPublicKey? PeerIdentity { get; private set; }

    public bool IdentityRejected { get; private set; }

    public bool Resumed => Ticket is not null;

    /// <summary>The redeemed ticket, if the client resumed.</summary>
    public ResumptionTicketStore.Entry? Ticket { get; private set; }

    public override int[] GetSupportedGroups() => TlsSuite.Groups;

    public override TlsPskExternal? GetExternalPsk(IList<PskIdentity> identities)
    {
        if (tickets is null)
        {
            return null;
        }

        // Only the first offered identity is considered (clients offer one); it is removed from the store either way.
        if (identities.Count == 0 || tickets.Redeem(identities[0].Identity) is not { } entry)
        {
            return null;
        }

        Ticket = entry;
        PeerIdentity = entry.Peer.Identity;
        return new BasicTlsPskExternal(identities[0].Identity, Crypto.CreateSecret(entry.Key), PrfAlgorithm.tls13_hkdf_sha384);
    }

    public override CertificateRequest GetCertificateRequest() => new(TlsUtilities.EmptyBytes, [TlsSuite.MLDsa87], null, null);

    public override void NotifyClientCertificate(Certificate clientCertificate)
    {
        if (clientCertificate is null || clientCertificate.IsEmpty)
        {
            IdentityRejected = true;
            throw new TlsFatalAlert(AlertDescription.certificate_required);
        }

        var identity = IdentityCertificate.ReadPeerIdentity(clientCertificate);
        if (identity is null)
        {
            IdentityRejected = true;
            throw new TlsFatalAlert(AlertDescription.bad_certificate);
        }

        PeerIdentity = identity;
    }

    public override TlsCredentials GetCredentials() =>
        IdentityTlsSigner.CreateCredentials(m_context, localIdentity, TlsUtilities.EmptyBytes);

    protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

    protected override int[] GetSupportedCipherSuites() => TlsSuite.CipherSuites;

    protected override IList<ProtocolName> GetProtocolNames() => [TlsSuite.ApplicationProtocol];
}
