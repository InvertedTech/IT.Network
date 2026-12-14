using System.Security.Cryptography;

namespace IT.Cryptography.Tests;

public sealed class X25519AndArgon2idTests
{
    // RFC 7748 section 6.1.
    private static readonly byte[] AlicePrivate = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    private static readonly byte[] AlicePublic = Convert.FromHexString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    private static readonly byte[] BobPrivate = Convert.FromHexString("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    private static readonly byte[] BobPublic = Convert.FromHexString("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    private static readonly byte[] Shared = Convert.FromHexString("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void X25519_matches_RFC_7748(string provider)
    {
        var x25519 = Providers.Require(provider, p => p.X25519, "X25519");
        Assert.Equal(AlicePublic, x25519.GetPublicKey(AlicePrivate));
        Assert.Equal(BobPublic, x25519.GetPublicKey(BobPrivate));
        var secret = new byte[IX25519.KeySize];
        x25519.Agree(AlicePrivate, BobPublic, secret);
        Assert.Equal(Shared, secret);
        x25519.Agree(BobPrivate, AlicePublic, secret);
        Assert.Equal(Shared, secret);
    }

    [Theory]
    [MemberData(nameof(Providers.Names), MemberType = typeof(Providers))]
    public void X25519_rejects_small_order_and_malformed_keys(string provider)
    {
        var x25519 = Providers.Require(provider, p => p.X25519, "X25519");
        var secret = new byte[IX25519.KeySize];
        Assert.ThrowsAny<CryptographicException>(() => x25519.Agree(AlicePrivate, new byte[IX25519.KeySize], secret));
        Assert.ThrowsAny<CryptographicException>(() => x25519.Agree(AlicePrivate, BobPublic.AsSpan(1), secret));
        Assert.ThrowsAny<CryptographicException>(() => x25519.GetPublicKey(new byte[31]));
    }

    [Fact]
    public void X25519_interoperates_across_providers()
    {
        var platform = Providers.Require(PlatformCryptoProvider.ProviderName, p => p.X25519, "X25519");
        var managed = ManagedCryptoProvider.Instance.X25519;
        var a = RandomNumberGenerator.GetBytes(IX25519.KeySize);
        var b = RandomNumberGenerator.GetBytes(IX25519.KeySize);
        Assert.Equal(platform.GetPublicKey(a), managed.GetPublicKey(a));
        var fromPlatform = new byte[IX25519.KeySize];
        var fromManaged = new byte[IX25519.KeySize];
        platform.Agree(a, managed.GetPublicKey(b), fromPlatform);
        managed.Agree(b, platform.GetPublicKey(a), fromManaged);
        Assert.Equal(fromPlatform, fromManaged);
    }

    [Fact]
    public void Argon2id_matches_RFC_9106()
    {
        // RFC 9106 section 5.3.
        var output = new byte[32];
        ManagedCryptoProvider.Argon2idDeriveKey(
            Enumerable.Repeat((byte)1, 32).ToArray(),
            Enumerable.Repeat((byte)2, 16).ToArray(),
            Enumerable.Repeat((byte)3, 8).ToArray(),
            Enumerable.Repeat((byte)4, 12).ToArray(),
            new Argon2idParameters(iterations: 3, memoryKiB: 32, parallelism: 4),
            output);
        Assert.Equal(Convert.FromHexString("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"), output);
    }

    [Fact]
    public void Argon2id_is_deterministic_and_validates_inputs()
    {
        var argon = CryptoProviderSet.Default.Argon2id;
        var parameters = new Argon2idParameters(iterations: 1, memoryKiB: 64, parallelism: 1);
        var salt = RandomNumberGenerator.GetBytes(16);
        var first = new byte[32];
        var second = new byte[32];
        argon.DeriveKey("password"u8, salt, parameters, first);
        argon.DeriveKey("password"u8, salt, parameters, second);
        Assert.Equal(first, second);
        argon.DeriveKey("passwore"u8, salt, parameters, second);
        Assert.NotEqual(first, second);

        Assert.Throws<ArgumentException>(() => argon.DeriveKey("p"u8, new byte[15], parameters, first));
        Assert.Throws<ArgumentException>(() => argon.DeriveKey("p"u8, salt, parameters, new byte[3]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idParameters(0, 64, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idParameters(1, 31, 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2idParameters(1, 64, 0));
    }
}
