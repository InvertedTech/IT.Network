using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;

namespace IT.Identity;

/// <summary>
/// BIP-39 mnemonic encoding of 256 bits of entropy as 24 words from the BIP-39 English wordlist, with the
/// standard 8-bit SHA-256 checksum. Used to write down and restore an identity seed.
/// </summary>
/// <remarks>
/// <para>Only the BIP-39 entropy ↔ mnemonic mapping is used: the entropy <em>is</em> the ML-DSA-87 identity seed.
/// The BIP-39 PBKDF2 "mnemonic to seed" step and its optional passphrase are not used, so a phrase from a
/// cryptocurrency wallet restores a different (unrelated) identity, and no passphrase can be added.</para>
/// <para>The phrase is as sensitive as the private key. Returned strings cannot be wiped from memory; callers
/// should keep them short-lived and never log them.</para>
/// </remarks>
public static class RecoveryPhrase
{
    /// <summary>Number of words in a phrase.</summary>
    public const int WordCount = 24;

    /// <summary>Entropy size in bytes.</summary>
    public const int EntropySize = 32;

    /// <summary>Upper bound on accepted input length, checked before any parsing work.</summary>
    public const int MaxLength = 512;

    private const int BitsPerWord = 11;
    private static readonly Lazy<Wordlist> English = new(Wordlist.LoadEnglish);

    /// <summary>Encodes 32 bytes of entropy as 24 lowercase words separated by single spaces.</summary>
    /// <exception cref="ArgumentException"><paramref name="entropy"/> is not 32 bytes.</exception>
    public static string Encode(ReadOnlySpan<byte> entropy)
    {
        if (entropy.Length != EntropySize)
        {
            throw new ArgumentException($"Entropy must be {EntropySize} bytes.", nameof(entropy));
        }

        var words = English.Value.Words;
        Span<byte> bits = stackalloc byte[EntropySize + 1];
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        try
        {
            entropy.CopyTo(bits);
            SHA256.HashData(entropy, hash);
            bits[EntropySize] = hash[0];
            var builder = new StringBuilder(WordCount * 9);
            for (var i = 0; i < WordCount; i++)
            {
                if (i > 0)
                {
                    builder.Append(' ');
                }

                builder.Append(words[ReadIndex(bits, i)]);
            }

            return builder.ToString();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bits);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    /// <summary>
    /// Decodes a phrase to its 32 bytes of entropy. Words may be separated by any whitespace and are matched
    /// case-insensitively against the full BIP-39 English words (no prefix abbreviations).
    /// </summary>
    /// <exception cref="FormatException">The phrase is too long, does not have 24 words, contains a word outside the
    /// wordlist, or fails the checksum. Messages identify positions, never words.</exception>
    public static byte[] Decode(string phrase)
    {
        ArgumentNullException.ThrowIfNull(phrase);
        if (phrase.Length > MaxLength)
        {
            throw new FormatException($"Recovery phrase exceeds {MaxLength} characters.");
        }

        if (!Ascii.IsValid(phrase))
        {
            throw new FormatException("Recovery phrase must contain only ASCII letters and whitespace.");
        }

        var parts = phrase.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != WordCount)
        {
            throw new FormatException($"Recovery phrase must have {WordCount} words, not {parts.Length}.");
        }

        var lookup = English.Value.Indices;
        Span<byte> bits = stackalloc byte[EntropySize + 1];
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        try
        {
            bits.Clear();
            for (var i = 0; i < WordCount; i++)
            {
                if (!lookup.TryGetValue(parts[i], out var index))
                {
                    throw new FormatException($"Word {i + 1} is not in the BIP-39 English wordlist.");
                }

                WriteIndex(bits, i, index);
            }

            SHA256.HashData(bits[..EntropySize], hash);
            if (hash[0] != bits[EntropySize])
            {
                throw new FormatException("Recovery phrase checksum does not match (a word is wrong or out of order).");
            }

            return bits[..EntropySize].ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bits);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    // Reads the 11-bit big-endian group at word position i from a 264-bit buffer.
    private static int ReadIndex(ReadOnlySpan<byte> bits, int i)
    {
        var bit = i * BitsPerWord;
        Span<byte> window = stackalloc byte[4];
        window.Clear();
        bits.Slice(bit / 8, Math.Min(3, bits.Length - (bit / 8))).CopyTo(window);
        var value = BinaryPrimitives.ReadUInt32BigEndian(window);
        return (int)((value >> (32 - BitsPerWord - (bit % 8))) & 0x7FF);
    }

    private static void WriteIndex(Span<byte> bits, int i, int index)
    {
        var bit = i * BitsPerWord;
        for (var b = 0; b < BitsPerWord; b++)
        {
            if (((index >> (BitsPerWord - 1 - b)) & 1) != 0)
            {
                var position = bit + b;
                bits[position / 8] |= (byte)(0x80 >> (position % 8));
            }
        }
    }

    private sealed class Wordlist
    {
        // SHA-256 of bip-0039/english.txt from https://github.com/bitcoin/bips (MIT), commit ce1862ac.
        private static readonly byte[] ExpectedHash = Convert.FromHexString("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");

        private Wordlist(string[] words)
        {
            Words = words;
            Indices = words.Select((w, i) => (w, i)).ToFrozenDictionary(p => p.w, p => p.i, StringComparer.OrdinalIgnoreCase);
        }

        public string[] Words { get; }

        public FrozenDictionary<string, int> Indices { get; }

        public static Wordlist LoadEnglish()
        {
            using var stream = typeof(RecoveryPhrase).Assembly.GetManifestResourceStream("IT.Identity.Bip39.english.txt")
                ?? throw new InvalidOperationException("The BIP-39 English wordlist resource is missing.");
            using var buffer = new MemoryStream();
            stream.CopyTo(buffer);
            var bytes = buffer.ToArray();
            if (!SHA256.HashData(bytes).AsSpan().SequenceEqual(ExpectedHash))
            {
                throw new InvalidOperationException("The BIP-39 English wordlist resource does not match its pinned SHA-256.");
            }

            var words = Encoding.ASCII.GetString(bytes).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (words.Length != 2048)
            {
                throw new InvalidOperationException("The BIP-39 English wordlist must contain 2048 words.");
            }

            return new Wordlist(words);
        }
    }
}
