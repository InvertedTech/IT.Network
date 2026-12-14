using System.Net;
using System.Net.Sockets;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using Org.BouncyCastle.X509;

// Throwaway feasibility probe (not production code): BC TLS 1.3, mutual ML-DSA-87, SecP384r1MLKEM1024 only.
static (AsymmetricKeyParameter Priv, byte[] Der) MakeCert(string cn)
{
    var gen = new MLDsaKeyPairGenerator();
    gen.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_87));
    var kp = gen.GenerateKeyPair();
    var cg = new X509V3CertificateGenerator();
    var name = new X509Name($"CN={cn}");
    cg.SetSerialNumber(BigInteger.One);
    cg.SetIssuerDN(name);
    cg.SetSubjectDN(name);
    cg.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
    cg.SetNotAfter(DateTime.UtcNow.AddHours(1));
    cg.SetPublicKey(kp.Public);
    var cert = cg.Generate(new Asn1SignatureFactory("ML-DSA-87", kp.Private));
    return (kp.Private, cert.GetEncoded());
}

var mode = args.Length > 0 ? args[0] : "loopback";
var port = args.Length > 1 ? int.Parse(args[1]) : 0;
var dir = args.Length > 2 ? args[2] : ".";

try
{
    if (mode == "client")
    {
        var cc = MakeCert("bc-client");
        using var tcp = new TcpClient();
        tcp.Connect(IPAddress.Loopback, port);
        var proto = new TlsClientProtocol(tcp.GetStream());
        var client = new PqClient(new BcTlsCrypto(new SecureRandom()), cc);
        proto.Connect(client);
        proto.Stream.Write("hello\n"u8);
        proto.Stream.Flush();
        Console.WriteLine($"RESULT: BC client OK group=0x{client.Group:X4} serverCert={client.PeerSubject}");
        proto.Close();
        return 0;
    }

    if (mode == "server")
    {
        var sc = MakeCert("bc-server");
        var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        Console.WriteLine("listening");
        using var tcp = listener.AcceptTcpClient();
        var proto = new TlsServerProtocol(tcp.GetStream());
        var server = new PqServer(new BcTlsCrypto(new SecureRandom()), sc);
        proto.Accept(server);
        var buf = new byte[6];
        proto.Stream.ReadExactly(buf);
        Console.WriteLine($"RESULT: BC server OK group=0x{server.Group:X4} clientCert={server.PeerSubject}");
        proto.Close();
        return 0;
    }

    var serverCert = MakeCert("bc-server");
    var clientCert = MakeCert("bc-client");
    var l = new TcpListener(IPAddress.Loopback, 0);
    l.Start();
    var p = ((IPEndPoint)l.LocalEndpoint).Port;
    var srv = Task.Run(() =>
    {
        using var t = l.AcceptTcpClient();
        var proto = new TlsServerProtocol(t.GetStream());
        var server = new PqServer(new BcTlsCrypto(new SecureRandom()), serverCert);
        proto.Accept(server);
        var buf = new byte[5];
        proto.Stream.ReadExactly(buf);
        proto.Stream.Write(buf);
        return $"server: group=0x{server.Group:X4} sawClient={server.PeerSubject}";
    });
    using var ct = new TcpClient();
    ct.Connect(IPAddress.Loopback, p);
    var cp = new TlsClientProtocol(ct.GetStream());
    var c = new PqClient(new BcTlsCrypto(new SecureRandom()), clientCert);
    cp.Connect(c);
    cp.Stream.Write("hello"u8);
    var echo = new byte[5];
    cp.Stream.ReadExactly(echo);
    Console.WriteLine(srv.Result);
    Console.WriteLine($"client: group=0x{c.Group:X4} sawServer={c.PeerSubject}");
    Console.WriteLine("RESULT: BC loopback mutual ML-DSA-87 + SecP384r1MLKEM1024 OK");
    return 0;
}
catch (Exception ex)
{
    Console.WriteLine($"RESULT: FAILED {ex.GetType().Name}: {ex.Message}"); if (Environment.GetEnvironmentVariable("PROBE_TRACE") == "1") { Console.WriteLine(ex.StackTrace); }
    for (var inner = ex.InnerException; inner is not null; inner = inner.InnerException)
    {
        Console.WriteLine($"  inner {inner.GetType().Name}: {inner.Message}");
    }

    return 1;
}

static class Pq
{
    public static readonly int[] Groups = [NamedGroup.SecP384r1MLKEM1024];
    public static readonly SignatureAndHashAlgorithm MlDsa87 = SignatureScheme.GetSignatureAndHashAlgorithm(SignatureScheme.mldsa87);

    public static Certificate Chain(TlsCrypto crypto, byte[] der, byte[] context) =>
        new(context, [new CertificateEntry(crypto.CreateCertificate(der), null)]);

    public static string Subject(Certificate? cert) =>
        cert is null || cert.IsEmpty ? "(none)" : X509CertificateStructure.GetInstance(cert.GetCertificateAt(0).GetEncoded()).Subject.ToString();
}

sealed class PqClient(TlsCrypto crypto, (AsymmetricKeyParameter Priv, byte[] Der) cert) : DefaultTlsClient(crypto)
{
    internal (AsymmetricKeyParameter Priv, byte[] Der) Cert => cert;

    public int Group => m_context.SecurityParameters.NegotiatedGroup;
    public string PeerSubject { get; private set; } = "";

    protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();
    protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) => Pq.Groups;
    protected override IList<SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms() => [Pq.MlDsa87];
    protected override int[] GetSupportedCipherSuites() => [CipherSuite.TLS_AES_256_GCM_SHA384];

    public override TlsAuthentication GetAuthentication() => new Auth(this);

    private sealed class Auth(PqClient owner) : TlsAuthentication
    {
        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
            // Probe only: accept any ML-DSA cert. Production would pin the peer ID fingerprint here.
            owner.PeerSubject = Pq.Subject(serverCertificate.Certificate);
        }

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) =>
            new BcDefaultTlsCredentialedSigner(
                new TlsCryptoParameters(owner.m_context), (BcTlsCrypto)owner.Crypto, owner.Cert.Priv,
                Pq.Chain(owner.Crypto, owner.Cert.Der, certificateRequest.GetCertificateRequestContext()), Pq.MlDsa87);
    }
}

sealed class PqServer(TlsCrypto crypto, (AsymmetricKeyParameter Priv, byte[] Der) cert) : DefaultTlsServer(crypto)
{

    public int Group => m_context.SecurityParameters.NegotiatedGroup;
    public string PeerSubject { get; private set; } = "";

    protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();
    public override int[] GetSupportedGroups() => Pq.Groups;
    protected override int[] GetSupportedCipherSuites() => [CipherSuite.TLS_AES_256_GCM_SHA384];

    public override CertificateRequest GetCertificateRequest() =>
        new(TlsUtilities.EmptyBytes, [Pq.MlDsa87], null, null);

    public override void NotifyClientCertificate(Certificate clientCertificate)
    {
        if (clientCertificate is null || clientCertificate.IsEmpty)
        {
            throw new TlsFatalAlert(AlertDescription.certificate_required);
        }

        PeerSubject = Pq.Subject(clientCertificate);
    }

    protected override TlsCredentialedSigner GetRsaSignerCredentials() => throw new TlsFatalAlert(AlertDescription.internal_error);

    public override TlsCredentials GetCredentials() =>
        new BcDefaultTlsCredentialedSigner(
            new TlsCryptoParameters(m_context), (BcTlsCrypto)Crypto, cert.Priv,
            Pq.Chain(Crypto, cert.Der, TlsUtilities.EmptyBytes), Pq.MlDsa87);
}
