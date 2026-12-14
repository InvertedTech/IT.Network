using System.Security.Cryptography;

namespace IT.Cryptography;

/// <summary>
/// Primitives from the .NET runtime (Windows CNG, OpenSSL, Apple). Availability is detected at runtime:
/// ML-DSA and ML-KEM need OS support (for example OpenSSL 3.5 or a recent Windows build); X25519 is used
/// only where the runtime exposes curve25519 and it passes the RFC 7748 self-test. Argon2id is never provided.
/// </summary>
public sealed class PlatformCryptoProvider : ICryptoProvider
{
    /// <summary>Provider name.</summary>
    public const string ProviderName = "dotnet-platform";

    private PlatformCryptoProvider()
    {
        MLDsa87 = MLDsa.IsSupported ? new PlatformMLDsa87() : null;
        MLKem1024 = MLKem.IsSupported ? new PlatformMLKem1024() : null;
        X25519 = PlatformX25519.TryCreate();
    }

    /// <summary>The shared instance.</summary>
    public static PlatformCryptoProvider Instance { get; } = new();

    /// <inheritdoc />
    public string Name => ProviderName;

    /// <inheritdoc />
    public IMLDsa87? MLDsa87 { get; }

    /// <inheritdoc />
    public IMLKem1024? MLKem1024 { get; }

    /// <inheritdoc />
    public IX25519? X25519 { get; }

    /// <inheritdoc />
    public IArgon2id? Argon2id => null;

    private sealed class PlatformMLDsa87 : IMLDsa87
    {
        public string ProviderName => PlatformCryptoProvider.ProviderName;

        public byte[] GetPublicKey(ReadOnlySpan<byte> seed)
        {
            using var key = ImportSeed(seed);
            return key.ExportMLDsaPublicKey();
        }

        public byte[] Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
        {
            Guard.Context(context);
            using var key = ImportSeed(seed);
            var signature = new byte[IMLDsa87.SignatureSize];
            key.SignData(message, signature, context);
            return signature;
        }

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
        {
            Guard.KeyLength(publicKey, IMLDsa87.PublicKeySize, "ML-DSA-87 public key");
            Guard.Context(context);
            if (signature.Length != IMLDsa87.SignatureSize)
            {
                return false;
            }

            using var key = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa87, publicKey);
            return key.VerifyData(message, signature, context);
        }

        private static MLDsa ImportSeed(ReadOnlySpan<byte> seed)
        {
            Guard.KeyLength(seed, IMLDsa87.SeedSize, "ML-DSA-87 seed");
            return MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa87, seed);
        }
    }

    private sealed class PlatformMLKem1024 : IMLKem1024
    {
        public string ProviderName => PlatformCryptoProvider.ProviderName;

        public byte[] GetEncapsulationKey(ReadOnlySpan<byte> seed)
        {
            using var key = ImportSeed(seed);
            return key.ExportEncapsulationKey();
        }

        public void Encapsulate(ReadOnlySpan<byte> encapsulationKey, Span<byte> ciphertext, Span<byte> sharedSecret)
        {
            Guard.KeyLength(encapsulationKey, IMLKem1024.EncapsulationKeySize, "ML-KEM-1024 encapsulation key");
            Guard.BufferLength(ciphertext, IMLKem1024.CiphertextSize, nameof(ciphertext));
            Guard.BufferLength(sharedSecret, IMLKem1024.SharedSecretSize, nameof(sharedSecret));
            using var key = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, encapsulationKey);
            key.Encapsulate(ciphertext, sharedSecret);
        }

        public void Decapsulate(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            using var key = ImportSeed(seed);
            Decapsulate(key, ciphertext, sharedSecret);
        }

        internal static void DecapsulateExpanded(ReadOnlySpan<byte> decapsulationKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            using var key = MLKem.ImportDecapsulationKey(MLKemAlgorithm.MLKem1024, decapsulationKey);
            Decapsulate(key, ciphertext, sharedSecret);
        }

        private static void Decapsulate(MLKem key, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            Guard.KeyLength(ciphertext, IMLKem1024.CiphertextSize, "ML-KEM-1024 ciphertext");
            Guard.BufferLength(sharedSecret, IMLKem1024.SharedSecretSize, nameof(sharedSecret));
            key.Decapsulate(ciphertext, sharedSecret);
        }

        private static MLKem ImportSeed(ReadOnlySpan<byte> seed)
        {
            Guard.KeyLength(seed, IMLKem1024.SeedSize, "ML-KEM-1024 seed");
            return MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem1024, seed);
        }
    }

    internal static void MLKem1024DecapsulateExpanded(ReadOnlySpan<byte> decapsulationKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) =>
        PlatformMLKem1024.DecapsulateExpanded(decapsulationKey, ciphertext, sharedSecret);

    private sealed class PlatformX25519 : IX25519
    {
        // RFC 7748 section 6.1 (Alice's key pair and the shared secret with Bob).
        private static readonly byte[] SelfTestPrivate = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        private static readonly byte[] SelfTestPublic = Convert.FromHexString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        private static readonly byte[] SelfTestPeer = Convert.FromHexString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        private static readonly byte[] SelfTestShared = Convert.FromHexString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        private static readonly ECCurve Curve = ECCurve.CreateFromFriendlyName("curve25519");

        public string ProviderName => PlatformCryptoProvider.ProviderName;

        public static PlatformX25519? TryCreate()
        {
            try
            {
                var candidate = new PlatformX25519();
                Span<byte> shared = stackalloc byte[IX25519.KeySize];
                candidate.Agree(SelfTestPrivate, SelfTestPeer, shared);
                return candidate.GetPublicKey(SelfTestPrivate).AsSpan().SequenceEqual(SelfTestPublic) && shared.SequenceEqual(SelfTestShared)
                    ? candidate
                    : null;
            }
            catch (Exception e) when (e is PlatformNotSupportedException or CryptographicException or ArgumentException)
            {
                return null;
            }
        }

        public byte[] GetPublicKey(ReadOnlySpan<byte> privateKey)
        {
            using var key = ImportPrivate(privateKey);
            return key.ExportParameters(includePrivateParameters: false).Q.X!;
        }

        public void Agree(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
        {
            Guard.KeyLength(peerPublicKey, IX25519.KeySize, "X25519 public key");
            Guard.BufferLength(sharedSecret, IX25519.KeySize, nameof(sharedSecret));
            using var key = ImportPrivate(privateKey);
            using var peer = ECDiffieHellman.Create(new ECParameters
            {
                Curve = Curve,
                Q = new ECPoint { X = peerPublicKey.ToArray(), Y = new byte[IX25519.KeySize] },
            });
            var secret = key.DeriveRawSecretAgreement(peer.PublicKey);
            try
            {
                Guard.KeyLength(secret, IX25519.KeySize, "X25519 shared secret");
                Guard.NotAllZero(secret);
                secret.CopyTo(sharedSecret);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }

        private static ECDiffieHellman ImportPrivate(ReadOnlySpan<byte> privateKey)
        {
            Guard.KeyLength(privateKey, IX25519.KeySize, "X25519 private key");
            var d = privateKey.ToArray();
            try
            {
                return ECDiffieHellman.Create(new ECParameters { Curve = Curve, D = d });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(d);
            }
        }
    }
}
