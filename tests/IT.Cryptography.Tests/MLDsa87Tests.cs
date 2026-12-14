using System.Security.Cryptography;

namespace IT.Cryptography.Tests;

public sealed class MLDsa87Tests
{
    private static readonly byte[] Context = "IT.Cryptography.Tests"u8.ToArray();

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void Key_generation_matches_NIST_ACVP(string provider)
    {
        var mldsa = Providers.Require(provider, p => p.MLDsa87, "ML-DSA-87");
        foreach (var vector in Vectors.Load("mldsa87-keygen.json"))
        {
            Assert.True(vector.Hex("pk").AsSpan().SequenceEqual(mldsa.GetPublicKey(vector.Hex("seed"))), $"tcId {vector.Id()}");
        }
    }

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void Verification_matches_NIST_ACVP(string provider)
    {
        var mldsa = Providers.Require(provider, p => p.MLDsa87, "ML-DSA-87");
        var vectors = Vectors.Load("mldsa87-sigver.json");
        Assert.Contains(vectors, v => v.Bool("testPassed"));
        Assert.Contains(vectors, v => !v.Bool("testPassed"));
        foreach (var vector in vectors)
        {
            var valid = mldsa.Verify(vector.Hex("pk"), vector.Hex("message"), vector.Hex("context"), vector.Hex("signature"));
            Assert.True(vector.Bool("testPassed") == valid, $"tcId {vector.Id()}");
        }
    }

    [Fact]
    public void Signatures_verify_across_providers_and_bind_the_context()
    {
        var platform = Providers.Require(PlatformCryptoProvider.ProviderName, p => p.MLDsa87, "ML-DSA-87");
        var managed = ManagedCryptoProvider.Instance.MLDsa87;
        var seed = RandomNumberGenerator.GetBytes(IMLDsa87.SeedSize);
        var message = RandomNumberGenerator.GetBytes(1000);

        Assert.Equal(platform.GetPublicKey(seed), managed.GetPublicKey(seed));
        var publicKey = managed.GetPublicKey(seed);

        foreach (var (signer, verifier) in new[] { (platform, managed), (managed, platform) })
        {
            var signature = signer.Sign(seed, message, Context);
            Assert.Equal(IMLDsa87.SignatureSize, signature.Length);
            Assert.True(verifier.Verify(publicKey, message, Context, signature));
            Assert.False(verifier.Verify(publicKey, message, "other context"u8, signature));
            Assert.False(verifier.Verify(publicKey, message.AsSpan(1), Context, signature));
        }
    }

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void Malformed_inputs_are_rejected(string provider)
    {
        var mldsa = Providers.Require(provider, p => p.MLDsa87, "ML-DSA-87");
        var seed = RandomNumberGenerator.GetBytes(IMLDsa87.SeedSize);
        var publicKey = mldsa.GetPublicKey(seed);
        var signature = mldsa.Sign(seed, "m"u8, Context);

        Assert.False(mldsa.Verify(publicKey, "m"u8, Context, signature.AsSpan(1)));
        Assert.False(mldsa.Verify(publicKey, "m"u8, Context, [.. signature, 0]));
        Assert.ThrowsAny<CryptographicException>(() => mldsa.Verify(publicKey.AsSpan(1), "m"u8, Context, signature));
        Assert.ThrowsAny<CryptographicException>(() => mldsa.GetPublicKey(new byte[31]));
        Assert.Throws<ArgumentException>(() => mldsa.Sign(seed, "m"u8, new byte[256]));
    }
}
