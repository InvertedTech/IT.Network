using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace IT.Cryptography;

/// <summary>
/// Bundled cross-platform fallback using BouncyCastle.Cryptography (MIT license). It implements every
/// <see cref="CryptoAlgorithm"/> on every platform. Randomness comes from the .NET system RNG.
/// Secrets passed to BouncyCastle are copied into arrays it owns; those copies cannot be reliably erased.
/// </summary>
public sealed class ManagedCryptoProvider : ICryptoProvider
{
    /// <summary>Provider name.</summary>
    public const string ProviderName = "bouncycastle";

    private ManagedCryptoProvider()
    {
    }

    /// <summary>The shared instance.</summary>
    public static ManagedCryptoProvider Instance { get; } = new();

    /// <inheritdoc />
    public string Name => ProviderName;

    /// <inheritdoc />
    public IMLDsa87 MLDsa87 { get; } = new ManagedMLDsa87();

    /// <inheritdoc />
    public IMLKem1024 MLKem1024 { get; } = new ManagedMLKem1024();

    /// <inheritdoc />
    public IX25519 X25519 { get; } = new ManagedX25519();

    /// <inheritdoc />
    public IArgon2id Argon2id { get; } = new ManagedArgon2id();

    IMLDsa87? ICryptoProvider.MLDsa87 => MLDsa87;

    IMLKem1024? ICryptoProvider.MLKem1024 => MLKem1024;

    IX25519? ICryptoProvider.X25519 => X25519;

    IArgon2id? ICryptoProvider.Argon2id => Argon2id;

    internal static void MLKem1024DecapsulateExpanded(ReadOnlySpan<byte> decapsulationKey, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        var key = MLKemPrivateKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, decapsulationKey.ToArray());
        ManagedMLKem1024.Decapsulate(key, ciphertext, sharedSecret);
    }

    internal static void Argon2idDeriveKey(
        ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> associatedData,
        Argon2idParameters parameters, Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        Guard.Output(destination);
        var builder = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithIterations(parameters.Iterations)
            .WithMemoryAsKB(parameters.MemoryKiB)
            .WithParallelism(parameters.Parallelism)
            .WithSalt(salt.ToArray());
        if (!secret.IsEmpty)
        {
            builder.WithSecret(secret.ToArray());
        }

        if (!associatedData.IsEmpty)
        {
            builder.WithAdditional(associatedData.ToArray());
        }

        var passwordCopy = password.ToArray();
        var output = new byte[destination.Length];
        try
        {
            var generator = new Argon2BytesGenerator();
            generator.Init(builder.Build());
            generator.GenerateBytes(passwordCopy, output);
            output.CopyTo(destination);
        }
        finally
        {
            builder.Clear();
            CryptographicOperations.ZeroMemory(passwordCopy);
            CryptographicOperations.ZeroMemory(output);
        }
    }

    private static SecureRandom NewRandom() => new();

    private sealed class ManagedMLDsa87 : IMLDsa87
    {
        public string ProviderName => ManagedCryptoProvider.ProviderName;

        public byte[] GetPublicKey(ReadOnlySpan<byte> seed) => FromSeed(seed).GetPublicKeyEncoded();

        public byte[] Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
        {
            Guard.Context(context);
            var key = FromSeed(seed);
            var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
            signer.Init(true, new ParametersWithContext(new ParametersWithRandom(key, NewRandom()), context));
            signer.BlockUpdate(message);
            return signer.GenerateSignature();
        }

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
        {
            Guard.KeyLength(publicKey, IMLDsa87.PublicKeySize, "ML-DSA-87 public key");
            Guard.Context(context);
            if (signature.Length != IMLDsa87.SignatureSize)
            {
                return false;
            }

            var key = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, publicKey.ToArray());
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
            verifier.Init(false, new ParametersWithContext(key, context));
            verifier.BlockUpdate(message);
            return verifier.VerifySignature(signature.ToArray());
        }

        private static MLDsaPrivateKeyParameters FromSeed(ReadOnlySpan<byte> seed)
        {
            Guard.KeyLength(seed, IMLDsa87.SeedSize, "ML-DSA-87 seed");
            var copy = seed.ToArray();
            try
            {
                return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_87, copy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
            }
        }
    }

    private sealed class ManagedMLKem1024 : IMLKem1024
    {
        public string ProviderName => ManagedCryptoProvider.ProviderName;

        public byte[] GetEncapsulationKey(ReadOnlySpan<byte> seed) => FromSeed(seed).GetPublicKeyEncoded();

        public void Encapsulate(ReadOnlySpan<byte> encapsulationKey, Span<byte> ciphertext, Span<byte> sharedSecret)
        {
            Guard.KeyLength(encapsulationKey, IMLKem1024.EncapsulationKeySize, "ML-KEM-1024 encapsulation key");
            Guard.BufferLength(ciphertext, IMLKem1024.CiphertextSize, nameof(ciphertext));
            Guard.BufferLength(sharedSecret, IMLKem1024.SharedSecretSize, nameof(sharedSecret));
            MLKemPublicKeyParameters key;
            try
            {
                key = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, encapsulationKey.ToArray());
            }
            catch (ArgumentException e)
            {
                throw new CryptographicException("ML-KEM-1024 encapsulation key failed the FIPS 203 input check.", e);
            }

            var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
            encapsulator.Init(new ParametersWithRandom(key, NewRandom()));
            encapsulator.Encapsulate(ciphertext, sharedSecret);
        }

        public void Decapsulate(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret) =>
            Decapsulate(FromSeed(seed), ciphertext, sharedSecret);

        internal static void Decapsulate(MLKemPrivateKeyParameters key, ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
        {
            Guard.KeyLength(ciphertext, IMLKem1024.CiphertextSize, "ML-KEM-1024 ciphertext");
            Guard.BufferLength(sharedSecret, IMLKem1024.SharedSecretSize, nameof(sharedSecret));
            var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
            decapsulator.Init(key);
            decapsulator.Decapsulate(ciphertext, sharedSecret);
        }

        private static MLKemPrivateKeyParameters FromSeed(ReadOnlySpan<byte> seed)
        {
            Guard.KeyLength(seed, IMLKem1024.SeedSize, "ML-KEM-1024 seed");
            var copy = seed.ToArray();
            try
            {
                return MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, copy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
            }
        }
    }

    private sealed class ManagedX25519 : IX25519
    {
        public string ProviderName => ManagedCryptoProvider.ProviderName;

        public byte[] GetPublicKey(ReadOnlySpan<byte> privateKey)
        {
            Guard.KeyLength(privateKey, IX25519.KeySize, "X25519 private key");
            return new X25519PrivateKeyParameters(privateKey).GeneratePublicKey().GetEncoded();
        }

        public void Agree(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> peerPublicKey, Span<byte> sharedSecret)
        {
            Guard.KeyLength(privateKey, IX25519.KeySize, "X25519 private key");
            Guard.KeyLength(peerPublicKey, IX25519.KeySize, "X25519 public key");
            Guard.BufferLength(sharedSecret, IX25519.KeySize, nameof(sharedSecret));
            var agreement = new X25519Agreement();
            agreement.Init(new X25519PrivateKeyParameters(privateKey));
            try
            {
                agreement.CalculateAgreement(new X25519PublicKeyParameters(peerPublicKey), sharedSecret);
            }
            catch (InvalidOperationException e)
            {
                CryptographicOperations.ZeroMemory(sharedSecret);
                throw new CryptographicException("X25519 produced an all-zero shared secret (small-order public key).", e);
            }

            Guard.NotAllZero(sharedSecret);
        }
    }

    private sealed class ManagedArgon2id : IArgon2id
    {
        public string ProviderName => ManagedCryptoProvider.ProviderName;

        public void DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Argon2idParameters parameters, Span<byte> destination)
        {
            Guard.Salt(salt);
            Argon2idDeriveKey(password, salt, [], [], parameters, destination);
        }
    }
}
