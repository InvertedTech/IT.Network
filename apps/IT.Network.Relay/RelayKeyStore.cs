using System.Security.Cryptography;

using IT.HyperDHT;
using IT.Identity;

namespace IT.Network.Relay;

/// <summary>
/// The relay's HyperDHT key pair, kept as its 32-byte seed in an <see cref="EncryptedKeyFile"/>. The passphrase is read
/// from a file (for example a Docker secret), never from the environment or the command line.
/// </summary>
internal static class RelayKeyStore
{
    public const string ContentType = "it.network.relay-seed";
    public const int MinPassphraseBytes = 16;
    public const int MaxPassphraseBytes = 1024;

    /// <summary>Creates a new key file. Refuses to replace an existing file so a relay identity is never lost silently.</summary>
    public static async Task<HyperDhtKeyPair> CreateAsync(string keyFile, string passphraseFile, CancellationToken cancellationToken)
    {
        var passphrase = await ReadPassphraseAsync(passphraseFile, cancellationToken).ConfigureAwait(false);
        var seed = RandomNumberGenerator.GetBytes(HyperDhtKeyPair.SeedLength);
        try
        {
            if (File.Exists(keyFile))
            {
                throw new IOException($"The key file '{keyFile}' already exists; refusing to overwrite it.");
            }

            var keyPair = HyperDhtKeyPair.FromSeed(seed);
            try
            {
                var sealedFile = EncryptedKeyFile.Seal(seed, passphrase, ContentType);
                await EncryptedKeyFile.WriteAtomicAsync(keyFile, sealedFile, cancellationToken).ConfigureAwait(false);
                return keyPair;
            }
            catch
            {
                keyPair.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(passphrase);
        }
    }

    /// <summary>Opens an existing key file.</summary>
    /// <exception cref="KeyFileException">The file is malformed, of another content type, or the passphrase is wrong.</exception>
    public static async Task<HyperDhtKeyPair> LoadAsync(string keyFile, string passphraseFile, CancellationToken cancellationToken)
    {
        var passphrase = await ReadPassphraseAsync(passphraseFile, cancellationToken).ConfigureAwait(false);
        byte[]? seed = null;
        try
        {
            var file = await EncryptedKeyFile.ReadAsync(keyFile, cancellationToken: cancellationToken).ConfigureAwait(false);
            seed = EncryptedKeyFile.Open(file, passphrase, ContentType);
            if (seed.Length != HyperDhtKeyPair.SeedLength)
            {
                throw new KeyFileException(KeyFileError.Malformed, "The relay key file does not hold a 32-byte seed.");
            }

            return HyperDhtKeyPair.FromSeed(seed);
        }
        finally
        {
            if (seed is not null)
            {
                CryptographicOperations.ZeroMemory(seed);
            }

            CryptographicOperations.ZeroMemory(passphrase);
        }
    }

    /// <summary>Reads the passphrase bytes, dropping one trailing line ending (as left by <c>echo</c>).</summary>
    public static async Task<byte[]> ReadPassphraseAsync(string path, CancellationToken cancellationToken)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new IOException($"The passphrase file '{path}' does not exist.");
        }

        if (info.Length > MaxPassphraseBytes + 2)
        {
            throw new IOException($"The passphrase file '{path}' is larger than {MaxPassphraseBytes} bytes.");
        }

        var bytes = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        var length = bytes.Length;
        if (length > 0 && bytes[length - 1] == (byte)'\n')
        {
            length--;
            if (length > 0 && bytes[length - 1] == (byte)'\r')
            {
                length--;
            }
        }

        if (length < MinPassphraseBytes || length > MaxPassphraseBytes)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new IOException($"The passphrase must be {MinPassphraseBytes}-{MaxPassphraseBytes} bytes (got {length}).");
        }

        var passphrase = bytes[..length];
        CryptographicOperations.ZeroMemory(bytes);
        return passphrase;
    }
}
