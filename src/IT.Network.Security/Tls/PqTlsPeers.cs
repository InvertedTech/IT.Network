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
}

/// <summary>
/// TLS 1.3 client restricted to the approved suite. Session resumption and early data are never offered; the server
/// certificate must carry a valid ML-DSA-87 identity and, when pinned, the expected peer's key, checked before the client
/// discloses its own certificate.
/// </summary>
internal sealed class PqTlsClient(TlsCrypto crypto, IdentityKey localIdentity, PeerId? expectedPeer) : DefaultTlsClient(crypto), IPqTlsPeer
{
    private readonly IdentityKey _localIdentity = localIdentity;
    private readonly PeerId? _expectedPeer = expectedPeer;

    public TlsContext Context => m_context;

    public IdentityPublicKey? PeerIdentity { get; private set; }

    public bool IdentityRejected { get; private set; }

    public override TlsSession? GetSessionToResume() => null;

    // No external PSKs: every session is a full certificate-authenticated hybrid handshake (defense in depth; BC defaults are also null).
    public override IList<TlsPskExternal>? GetExternalPsks() => null;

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
/// TLS 1.3 server restricted to the approved suite. A client certificate is mandatory; resumption tickets and external
/// PSKs are not supported.
/// </summary>
internal sealed class PqTlsServer(TlsCrypto crypto, IdentityKey localIdentity) : DefaultTlsServer(crypto), IPqTlsPeer
{
    public TlsContext Context => m_context;

    public IdentityPublicKey? PeerIdentity { get; private set; }

    public bool IdentityRejected { get; private set; }

    public override int[] GetSupportedGroups() => TlsSuite.Groups;

    public override TlsPskExternal? GetExternalPsk(IList<PskIdentity> identities) => null;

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
