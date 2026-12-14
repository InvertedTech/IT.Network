using System.Security.Cryptography;

namespace IT.Cryptography.Tests;

public sealed class MLKem1024Tests
{
    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void Key_generation_matches_NIST_ACVP(string provider)
    {
        var mlkem = Providers.Require(provider, p => p.MLKem1024, "ML-KEM-1024");
        foreach (var vector in Vectors.Load("mlkem1024-keygen.json"))
        {
            byte[] seed = [.. vector.Hex("d"), .. vector.Hex("z")];
            Assert.True(vector.Hex("ek").AsSpan().SequenceEqual(mlkem.GetEncapsulationKey(seed)), $"tcId {vector.Id()}");
        }
    }

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void Decapsulation_matches_NIST_ACVP(string provider)
    {
        Providers.Require(provider, p => p.MLKem1024, "ML-KEM-1024");
        Action<byte[], byte[], byte[]> decapsulate = provider == PlatformCryptoProvider.ProviderName
            ? (dk, c, k) => PlatformCryptoProvider.MLKem1024DecapsulateExpanded(dk, c, k)
            : (dk, c, k) => ManagedCryptoProvider.MLKem1024DecapsulateExpanded(dk, c, k);

        // For "modified ciphertext" cases (testPassed=false) ACVP's k is the FIPS 203 implicit-rejection secret,
        // so every case must reproduce k exactly.
        var vectors = Vectors.Load("mlkem1024-decap.json");
        Assert.Contains(vectors, v => !v.Bool("testPassed"));
        foreach (var vector in vectors)
        {
            var secret = new byte[IMLKem1024.SharedSecretSize];
            decapsulate(vector.Hex("dk"), vector.Hex("c"), secret);
            Assert.True(secret.AsSpan().SequenceEqual(vector.Hex("k")), $"tcId {vector.Id()}");
        }
    }

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void Encapsulation_key_check_matches_NIST_ACVP(string provider)
    {
        var mlkem = Providers.Require(provider, p => p.MLKem1024, "ML-KEM-1024");
        var vectors = Vectors.Load("mlkem1024-ekcheck.json");
        Assert.Contains(vectors, v => !v.Bool("testPassed"));
        foreach (var vector in vectors)
        {
            var ciphertext = new byte[IMLKem1024.CiphertextSize];
            var secret = new byte[IMLKem1024.SharedSecretSize];
            if (vector.Bool("testPassed"))
            {
                mlkem.Encapsulate(vector.Hex("ek"), ciphertext, secret);
            }
            else
            {
                Assert.ThrowsAny<CryptographicException>(() => mlkem.Encapsulate(vector.Hex("ek"), ciphertext, secret));
            }
        }
    }

    [Fact]
    public void Encapsulation_interoperates_across_providers()
    {
        var platform = Providers.Require(PlatformCryptoProvider.ProviderName, p => p.MLKem1024, "ML-KEM-1024");
        var managed = ManagedCryptoProvider.Instance.MLKem1024;
        var seed = RandomNumberGenerator.GetBytes(IMLKem1024.SeedSize);
        Assert.Equal(platform.GetEncapsulationKey(seed), managed.GetEncapsulationKey(seed));
        var encapsulationKey = managed.GetEncapsulationKey(seed);

        foreach (var (sender, receiver) in new[] { (platform, managed), (managed, platform) })
        {
            var ciphertext = new byte[IMLKem1024.CiphertextSize];
            var sent = new byte[IMLKem1024.SharedSecretSize];
            var received = new byte[IMLKem1024.SharedSecretSize];
            sender.Encapsulate(encapsulationKey, ciphertext, sent);
            receiver.Decapsulate(seed, ciphertext, received);
            Assert.Equal(sent, received);

            ciphertext[0] ^= 1;
            receiver.Decapsulate(seed, ciphertext, received);
            Assert.NotEqual(sent, received);
        }
    }

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void Malformed_lengths_are_rejected(string provider)
    {
        var mlkem = Providers.Require(provider, p => p.MLKem1024, "ML-KEM-1024");
        var seed = RandomNumberGenerator.GetBytes(IMLKem1024.SeedSize);
        var secret = new byte[IMLKem1024.SharedSecretSize];
        Assert.ThrowsAny<CryptographicException>(() => mlkem.GetEncapsulationKey(seed.AsSpan(1)));
        Assert.ThrowsAny<CryptographicException>(() => mlkem.Decapsulate(seed, new byte[IMLKem1024.CiphertextSize - 1], secret));
        Assert.ThrowsAny<CryptographicException>(() => mlkem.Encapsulate(new byte[10], new byte[IMLKem1024.CiphertextSize], secret));
        Assert.Throws<ArgumentException>(() => mlkem.Decapsulate(seed, new byte[IMLKem1024.CiphertextSize], new byte[31]));
    }
}
