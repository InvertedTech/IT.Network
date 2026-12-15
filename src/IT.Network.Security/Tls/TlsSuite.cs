using System.Runtime.CompilerServices;
using IT.Cryptography;
using IT.Identity;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.X509;

namespace IT.Network.Security.Tls;

/// <summary>The single TLS 1.3 suite this provider accepts (owner decision 2026-12-14).</summary>
internal static class TlsSuite
{
    public const string ProviderName = "BouncyCastle TLS 1.3";

    public const string ProtocolVersionText = "TLS 1.3";

    public const string ApplicationProtocolText = "itnet/1";

    public static readonly ProtocolName ApplicationProtocol = ProtocolName.AsUtf8Encoding(ApplicationProtocolText);

    public static readonly int[] Groups = [NamedGroup.SecP384r1MLKEM1024];

    public static readonly int[] CipherSuites = [CipherSuite.TLS_AES_256_GCM_SHA384];

    public static readonly SignatureAndHashAlgorithm MLDsa87 = SignatureScheme.GetSignatureAndHashAlgorithm(SignatureScheme.mldsa87);

    public static SecureSessionParameters Parameters { get; } = new(
        ProviderName, ProtocolVersionText, ApplicationProtocolText, "TLS_AES_256_GCM_SHA384", "SecP384r1MLKEM1024", "mldsa87");

    /// <summary>Parameters of a resumed session: the same key exchange, authenticated by the external PSK.</summary>
    public static SecureSessionParameters ResumedParameters { get; } = Parameters with { SignatureScheme = "external-psk (psk_dhe_ke)" };

    /// <summary>True if the negotiated parameters are exactly the approved suite.</summary>
    public static bool IsNegotiated(SecurityParameters parameters) =>
        TlsUtilities.IsTlsV13(parameters.NegotiatedVersion)
        && parameters.CipherSuite == CipherSuite.TLS_AES_256_GCM_SHA384
        && parameters.NegotiatedGroup == NamedGroup.SecP384r1MLKEM1024
        && ApplicationProtocol.Equals(parameters.ApplicationProtocol);
}

/// <summary>
/// The X.509 certificate that carries a device identity's ML-DSA-87 public key in TLS. Peers authenticate the key by
/// the CertificateVerify signature and pin it to a peer ID; no chain is validated. The certificate is signed by a
/// throwaway ML-DSA-87 key so that the identity key never signs arbitrary DER.
/// </summary>
internal static class IdentityCertificate
{
    private static readonly ConditionalWeakTable<IdentityKey, byte[]> s_cache = new();

    public static byte[] GetEncoded(IdentityKey key) => s_cache.GetValue(key, Create);

    private static byte[] Create(IdentityKey key)
    {
        var random = new SecureRandom();
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(random, MLDsaParameters.ml_dsa_87));
        var issuer = generator.GenerateKeyPair();

        var serial = new byte[16];
        random.NextBytes(serial);
        var builder = new X509V3CertificateGenerator();
        builder.SetSerialNumber(new BigInteger(1, serial));
        builder.SetIssuerDN(new X509Name("CN=IT.Network ephemeral issuer"));
        builder.SetSubjectDN(new X509Name("CN=IT.Network peer"));
        builder.SetNotBefore(new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        builder.SetNotAfter(new DateTime(9999, 12, 31, 23, 59, 59, DateTimeKind.Utc));
        builder.SetPublicKey(MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, key.PublicKey.Key.ToArray()));
        return builder.Generate(new Asn1SignatureFactory("ML-DSA-87", issuer.Private, random)).GetEncoded();
    }

    public static Certificate CreateChain(TlsCrypto crypto, IdentityKey key, byte[] requestContext) =>
        new(requestContext, [new CertificateEntry(crypto.CreateCertificate(GetEncoded(key)), null)]);

    /// <summary>Extracts the identity from a peer certificate message, or returns null if it is unacceptable.</summary>
    public static IdentityPublicKey? ReadPeerIdentity(Certificate? certificate)
    {
        if (certificate is null || certificate.Length != 1)
        {
            return null;
        }

        try
        {
            var spki = X509CertificateStructure.GetInstance(certificate.GetCertificateAt(0).GetEncoded()).SubjectPublicKeyInfo;
            if (!NistObjectIdentifiers.id_ml_dsa_87.Equals(spki.Algorithm.Algorithm) || spki.Algorithm.Parameters is not null
                || spki.PublicKey.PadBits != 0)
            {
                return null;
            }

            var key = spki.PublicKey.GetOctets();
            return key.Length == IMLDsa87.PublicKeySize ? IdentityPublicKey.Create(IdentitySuite.MLDsa87Sha512, key) : null;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or FormatException)
        {
            return null;
        }
    }
}

/// <summary>Signs CertificateVerify with an <see cref="IdentityKey"/> without exposing its seed.</summary>
internal sealed class IdentityTlsSigner(IdentityKey key) : TlsSigner
{
    public byte[] GenerateRawSignature(SignatureAndHashAlgorithm algorithm, byte[] hash) =>
        throw new TlsFatalAlert(AlertDescription.internal_error);

    public TlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) =>
        SignatureScheme.From(algorithm) == SignatureScheme.mldsa87
            ? new StreamSigner(key)
            : throw new TlsFatalAlert(AlertDescription.internal_error);

    public static TlsCredentialedSigner CreateCredentials(TlsContext context, IdentityKey key, byte[] requestContext) =>
        new DefaultTlsCredentialedSigner(
            new TlsCryptoParameters(context), new IdentityTlsSigner(key), IdentityCertificate.CreateChain(context.Crypto, key, requestContext), TlsSuite.MLDsa87);

    private sealed class StreamSigner(IdentityKey key) : TlsStreamSigner
    {
        private readonly MemoryStream _content = new();

        public Stream Stream => _content;

        public byte[] GetSignature() => key.SignTls13CertificateVerify(_content.ToArray());
    }
}
