using System.Security.Cryptography;
using System.Text.Json;

using IT.Cryptography;

namespace IT.Identity.Tests;

public sealed class RecoveryPhraseTests
{
    public static TheoryData<string, string> Vectors()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Vectors", "bip39-english-256.json");
        using var document = JsonDocument.Parse(File.ReadAllBytes(path));
        var data = new TheoryData<string, string>();
        foreach (var vector in document.RootElement.GetProperty("vectors").EnumerateArray())
        {
            data.Add(vector.GetProperty("entropy").GetString()!, vector.GetProperty("mnemonic").GetString()!);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void MatchesTrezorReferenceVectors(string entropyHex, string mnemonic)
    {
        var entropy = Convert.FromHexString(entropyHex);
        Assert.Equal(mnemonic, RecoveryPhrase.Encode(entropy));
        Assert.Equal(entropy, RecoveryPhrase.Decode(mnemonic));
    }

    [Fact]
    public void ReferenceVectorFileHasAll256BitEntries() =>
        Assert.Equal(8, Vectors().Count);

    [Fact]
    public void DecodeAcceptsAnyWhitespaceAndCase()
    {
        var entropy = RandomNumberGenerator.GetBytes(32);
        var words = RecoveryPhrase.Encode(entropy).Split(' ');
        var messy = "  " + string.Join("\t\n ", words.Select((w, i) => i % 2 == 0 ? w.ToUpperInvariant() : w)) + "\r\n";
        Assert.Equal(entropy, RecoveryPhrase.Decode(messy));
    }

    [Fact]
    public void DecodeRejectsMalformedPhrasesWithoutEchoingWords()
    {
        var words = "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length".Split(' ');
        string Join(IEnumerable<string> w) => string.Join(' ', w);

        var unknown = (string[])words.Clone();
        unknown[5] = "notaword";
        var accented = (string[])words.Clone();
        accented[3] = "café";

        string[] bad =
        [
            Join(words.Take(23)),
            Join(words.Append("abandon")),
            Join(unknown),
            Join(accented),
            Join(words.Select(w => w[..4])),
            new string('a', RecoveryPhrase.MaxLength + 1),
            string.Empty,
        ];
        foreach (var phrase in bad)
        {
            var error = Assert.Throws<FormatException>(() => RecoveryPhrase.Decode(phrase));
            Assert.DoesNotContain("notaword", error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("caf", error.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void DecodeRejectsSwappedWords()
    {
        var words = "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length".Split(' ');
        (words[0], words[1]) = (words[1], words[0]);
        Assert.Throws<FormatException>(() => RecoveryPhrase.Decode(string.Join(' ', words)));
    }

    [Fact]
    public void WrongLastWordFailsChecksum()
    {
        var entropy = new byte[32];
        var words = RecoveryPhrase.Encode(entropy).Split(' ');
        var accepted = 0;
        foreach (var last in new[] { "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract" })
        {
            words[^1] = last;
            try
            {
                RecoveryPhrase.Decode(string.Join(' ', words));
                accepted++;
            }
            catch (FormatException)
            {
            }
        }

        // The last word carries 3 entropy bits and the 8 checksum bits; only "art" is valid for all-zero entropy.
        Assert.Equal(0, accepted);
    }

    [Fact]
    public void EncodeRejectsOtherEntropySizes()
    {
        Assert.Throws<ArgumentException>(() => RecoveryPhrase.Encode(new byte[16]));
        Assert.Throws<ArgumentException>(() => RecoveryPhrase.Encode(new byte[33]));
    }

    [Fact]
    public void IdentityRoundTripsThroughThePhraseOnEveryProviderSet()
    {
        foreach (var crypto in new[] { CryptoProviderSet.Default, new CryptoProviderSet([ManagedCryptoProvider.Instance]) })
        {
            using var original = IdentityKey.Generate(crypto);
            var phrase = original.ExportRecoveryPhrase();
            using var restored = IdentityKey.FromRecoveryPhrase(phrase, crypto);
            Assert.Equal(original.PeerId, restored.PeerId);
            Assert.Equal(original.ExportSeed(), restored.ExportSeed());
        }
    }

    [Fact]
    public void PhraseIsDeterministicForASeed()
    {
        var seed = Convert.FromHexString("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c");
        using var fromSeed = IdentityKey.FromSeed(IdentitySuite.MLDsa87Sha512, seed);
        using var fromPhrase = IdentityKey.FromRecoveryPhrase(
            "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length");
        Assert.Equal(fromSeed.PeerId, fromPhrase.PeerId);
    }

    [Fact]
    public void ExportAfterDisposeThrows()
    {
        var key = IdentityKey.Generate();
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(key.ExportRecoveryPhrase);
    }
}
