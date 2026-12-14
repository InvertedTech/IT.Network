using System.Security.Cryptography;
using System.Text.Json;
using IT.Cryptography;

namespace IT.Identity.Tests;

public sealed class PeerIdTests
{
    private static readonly IMLDsa87 MLDsa = CryptoProviderSet.Default.MLDsa87;

    public static TheoryData<string> Vectors()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Vectors", "peerid-mldsa87-sha512.json");
        using var document = JsonDocument.Parse(File.ReadAllBytes(path));
        var data = new TheoryData<string>();
        foreach (var vector in document.RootElement.GetProperty("cases").EnumerateArray())
        {
            data.Add(vector.GetRawText());
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Matches_independent_vectors(string json)
    {
        using var vector = JsonDocument.Parse(json);
        var root = vector.RootElement;
        var publicKey = MLDsa.GetPublicKey(Convert.FromHexString(root.GetProperty("seed").GetString()!));
        var expected = root.GetProperty("peerId").GetString()!;

        var id = PeerId.FromPublicKey(IdentitySuite.MLDsa87Sha512, publicKey);
        Assert.Equal(expected, id.ToString());
        Assert.Equal(Convert.FromHexString(root.GetProperty("fingerprint").GetString()!), id.Fingerprint.ToArray());
        Assert.Equal(PeerId.Prefix.Length + IdentitySuite.MLDsa87Sha512Id.Length + 1 + 103, expected.Length);

        var parsed = PeerId.Parse(expected);
        Assert.Equal(id, parsed);
        Assert.Equal(id.GetHashCode(), parsed.GetHashCode());
        Assert.Same(IdentitySuite.MLDsa87Sha512, parsed.Suite);
        Assert.True(parsed.Matches(publicKey));
        Assert.False(parsed.Matches(MLDsa.GetPublicKey(RandomNumberGenerator.GetBytes(IMLDsa87.SeedSize))));
        Assert.False(parsed.Matches(publicKey.AsSpan(1)));
    }

    [Fact]
    public void Fingerprint_is_domain_separated()
    {
        var publicKey = MLDsa.GetPublicKey(new byte[IMLDsa87.SeedSize]);
        Assert.NotEqual(SHA512.HashData(publicKey), IdentitySuite.MLDsa87Sha512.ComputeFingerprint(publicKey));
        Assert.Throws<CryptographicException>(() => PeerId.FromPublicKey(IdentitySuite.MLDsa87Sha512, publicKey.AsSpan(1)));
    }

    [Fact]
    public void Only_the_canonical_form_parses()
    {
        var canonical = PeerId.FromPublicKey(IdentitySuite.MLDsa87Sha512, MLDsa.GetPublicKey(new byte[IMLDsa87.SeedSize])).ToString();
        Assert.True(PeerId.TryParse(canonical, out _));

        var encoded = canonical[(canonical.LastIndexOf(':') + 1)..];
        var last = encoded[^1];
        // 103 characters carry 515 bits; the final character's low 3 bits are padding and must be zero.
        var noncanonicalLast = "abcdefghijklmnopqrstuvwxyz234567"["abcdefghijklmnopqrstuvwxyz234567".IndexOf(last) | 1];

        string?[] rejected =
        [
            null,
            "",
            canonical.ToUpperInvariant(),
            "IT1" + canonical[3..],
            "it2" + canonical[3..],
            canonical[..^1],
            canonical + "a",
            canonical + "=",
            canonical + " ",
            " " + canonical,
            canonical[..^1] + noncanonicalLast,
            canonical[..^1] + "1",
            canonical[..^2] + "8" + canonical[^1],
            canonical.Replace("mldsa87-sha512", "mldsa87-sha256", StringComparison.Ordinal),
            canonical.Replace("mldsa87-sha512", "MLDSA87-SHA512", StringComparison.Ordinal),
            canonical.Replace(":mldsa87-sha512:", ":mldsa87-sha512::", StringComparison.Ordinal),
            "it1:mldsa87-sha512",
            "it1:" + encoded,
            canonical + new string('a', PeerId.MaxLength),
        ];

        foreach (var text in rejected)
        {
            Assert.False(PeerId.TryParse(text, out _), text);
        }

        Assert.Throws<FormatException>(() => PeerId.Parse(canonical[..^1]));
    }

    [Fact]
    public void Parsing_uses_the_supplied_registry()
    {
        var canonical = PeerId.FromPublicKey(IdentitySuite.MLDsa87Sha512, MLDsa.GetPublicKey(new byte[IMLDsa87.SeedSize])).ToString();
        var registry = new IdentitySuiteRegistry([IdentitySuite.MLDsa87Sha512]);
        Assert.True(PeerId.TryParse(canonical, registry, out var id));
        Assert.Equal(canonical, id.ToString());

        Assert.Throws<ArgumentException>(() => new IdentitySuiteRegistry([]));
        Assert.Throws<ArgumentException>(() => new IdentitySuiteRegistry([IdentitySuite.MLDsa87Sha512, IdentitySuite.MLDsa87Sha512]));
        Assert.True(IdentitySuiteRegistry.Default.TryGet("mldsa87-sha512", out _));
        Assert.False(IdentitySuiteRegistry.Default.TryGet("MLDSA87-SHA512", out _));
    }

    [Theory]
    [InlineData("mldsa87-sha512", true)]
    [InlineData("a", true)]
    [InlineData("abcdefghijklmnopqrstuvwxyz012345", true)]
    [InlineData("abcdefghijklmnopqrstuvwxyz0123456", false)]
    [InlineData("", false)]
    [InlineData("1abc", false)]
    [InlineData("-abc", false)]
    [InlineData("Abc", false)]
    [InlineData("a:b", false)]
    [InlineData("a_b", false)]
    public void Suite_identifier_syntax(string id, bool valid) => Assert.Equal(valid, IdentitySuite.IsValidId(id));
}
