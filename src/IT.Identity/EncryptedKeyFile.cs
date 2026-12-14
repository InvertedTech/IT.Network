using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using IT.Cryptography;

namespace IT.Identity;

/// <summary>
/// Portable, versioned, passphrase-encrypted container for a secret (for example an identity seed). The key is
/// derived with Argon2id and the secret sealed with AES-256-GCM; the whole header is authenticated.
/// </summary>
/// <remarks>
/// <para><b>Proposal v1, not frozen.</b> Layout (integers big-endian):</para>
/// <code>
/// "ITNETKEY" | u8 version=1 | u8 kdf=1 (Argon2id v0x13) | u8 aead=1 (AES-256-GCM)
/// | u8 len(contentType) | ASCII contentType
/// | u32 iterations | u32 memoryKiB | u32 parallelism | salt[16] | nonce[12]
/// | u32 len(ciphertext) | ciphertext | tag[16]
/// </code>
/// <para>Associated data is every byte before the ciphertext. The passphrase may be a user password or an
/// externally supplied secret for unattended operation. Unknown versions are rejected; there is no implicit migration.
/// Secrets are cleared on a best-effort basis only; managed memory erasure is not guaranteed.</para>
/// </remarks>
public static class EncryptedKeyFile
{
    /// <summary>Current format version.</summary>
    public const byte Version = 1;

    /// <summary>Maximum content type length.</summary>
    public const int MaxContentTypeLength = 64;

    private const byte KdfArgon2id = 1;
    private const byte AeadAes256Gcm = 1;
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;
    private static readonly byte[] Magic = "ITNETKEY"u8.ToArray();

    /// <summary>Encrypts <paramref name="secret"/> into key file bytes.</summary>
    /// <param name="secret">The secret to protect.</param>
    /// <param name="passphrase">Password bytes (for example UTF-8) or an externally supplied secret.</param>
    /// <param name="contentType">Kind of secret, checked when opening: 1-64 characters of [a-z0-9.-], starting with a letter.</param>
    /// <param name="kdf">Argon2id parameters; default <see cref="KeyFileLimits.DefaultKdf"/>.</param>
    /// <param name="limits">Bounds; default <see cref="KeyFileLimits.Default"/>.</param>
    /// <param name="crypto">Provider set used for Argon2id; default <see cref="CryptoProviderSet.Default"/>.</param>
    public static byte[] Seal(
        ReadOnlySpan<byte> secret,
        ReadOnlySpan<byte> passphrase,
        string contentType,
        Argon2idParameters? kdf = null,
        KeyFileLimits? limits = null,
        CryptoProviderSet? crypto = null)
    {
        ArgumentNullException.ThrowIfNull(contentType);
        if (!IsValidContentType(contentType))
        {
            throw new ArgumentException("Content types are 1-64 characters of [a-z0-9.-], starting with a letter.", nameof(contentType));
        }

        limits ??= KeyFileLimits.Default;
        kdf ??= KeyFileLimits.DefaultKdf;
        if (!limits.Allows(kdf) || !limits.MeetsMinimum(kdf))
        {
            throw new ArgumentOutOfRangeException(nameof(kdf), "Argon2id parameters are outside the key file limits.");
        }

        if (secret.Length > limits.MaxPayloadSize)
        {
            throw new ArgumentException($"Secret exceeds {limits.MaxPayloadSize} bytes.", nameof(secret));
        }

        var headerLength = HeaderLength(contentType.Length);
        var file = new byte[headerLength + secret.Length + TagSize];
        var writer = file.AsSpan();
        Magic.CopyTo(writer);
        writer[8] = Version;
        writer[9] = KdfArgon2id;
        writer[10] = AeadAes256Gcm;
        writer[11] = (byte)contentType.Length;
        var offset = 12 + Encoding.ASCII.GetBytes(contentType, writer[12..]);
        BinaryPrimitives.WriteUInt32BigEndian(writer[offset..], (uint)kdf.Iterations);
        BinaryPrimitives.WriteUInt32BigEndian(writer[(offset + 4)..], (uint)kdf.MemoryKiB);
        BinaryPrimitives.WriteUInt32BigEndian(writer[(offset + 8)..], (uint)kdf.Parallelism);
        offset += 12;
        var salt = writer.Slice(offset, SaltSize);
        RandomNumberGenerator.Fill(salt);
        var nonce = writer.Slice(offset + SaltSize, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        offset += SaltSize + NonceSize;
        BinaryPrimitives.WriteUInt32BigEndian(writer[offset..], (uint)secret.Length);

        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            (crypto ?? CryptoProviderSet.Default).Argon2id.DeriveKey(passphrase, salt, kdf, key);
            using var aead = new AesGcm(key, TagSize);
            aead.Encrypt(nonce, secret, writer.Slice(headerLength, secret.Length), writer[^TagSize..], writer[..headerLength]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        return file;
    }

    /// <summary>Decrypts key file bytes produced by <see cref="Seal"/>.</summary>
    /// <exception cref="KeyFileException">The file is malformed, unsupported, over the limits, of another content type, or fails authentication.</exception>
    public static byte[] Open(
        ReadOnlySpan<byte> file,
        ReadOnlySpan<byte> passphrase,
        string expectedContentType,
        KeyFileLimits? limits = null,
        CryptoProviderSet? crypto = null)
    {
        ArgumentNullException.ThrowIfNull(expectedContentType);
        limits ??= KeyFileLimits.Default;

        if (file.Length < 12 || !file[..8].SequenceEqual(Magic))
        {
            throw new KeyFileException(KeyFileError.Malformed, "Not an IT.Network key file.");
        }

        if (file[8] != Version || file[9] != KdfArgon2id || file[10] != AeadAes256Gcm)
        {
            throw new KeyFileException(KeyFileError.Unsupported, $"Unsupported key file version {file[8]} (kdf {file[9]}, aead {file[10]}).");
        }

        var contentTypeLength = file[11];
        var headerLength = HeaderLength(contentTypeLength);
        if (contentTypeLength is 0 or > MaxContentTypeLength || file.Length < headerLength + TagSize)
        {
            throw new KeyFileException(KeyFileError.Malformed, "Key file header is truncated or invalid.");
        }

        var contentType = Encoding.ASCII.GetString(file.Slice(12, contentTypeLength));
        if (!IsValidContentType(contentType))
        {
            throw new KeyFileException(KeyFileError.Malformed, "Key file content type is invalid.");
        }

        if (!string.Equals(contentType, expectedContentType, StringComparison.Ordinal))
        {
            throw new KeyFileException(KeyFileError.ContentTypeMismatch, $"Key file holds '{contentType}', expected '{expectedContentType}'.");
        }

        var offset = 12 + contentTypeLength;
        var iterations = BinaryPrimitives.ReadUInt32BigEndian(file[offset..]);
        var memoryKiB = BinaryPrimitives.ReadUInt32BigEndian(file[(offset + 4)..]);
        var parallelism = BinaryPrimitives.ReadUInt32BigEndian(file[(offset + 8)..]);
        offset += 12;
        var salt = file.Slice(offset, SaltSize);
        var nonce = file.Slice(offset + SaltSize, NonceSize);
        var ciphertextLength = BinaryPrimitives.ReadUInt32BigEndian(file[(offset + SaltSize + NonceSize)..]);

        if (iterations > (uint)limits.MaxIterations || memoryKiB > (uint)limits.MaxMemoryKiB || parallelism > (uint)limits.MaxParallelism
            || ciphertextLength > (uint)limits.MaxPayloadSize)
        {
            throw new KeyFileException(KeyFileError.LimitsExceeded, "Key file KDF parameters or payload size exceed the configured limits.");
        }

        if (file.Length != headerLength + (int)ciphertextLength + TagSize)
        {
            throw new KeyFileException(KeyFileError.Malformed, "Key file length does not match its header.");
        }

        Argon2idParameters kdf;
        try
        {
            kdf = new Argon2idParameters((int)iterations, (int)memoryKiB, (int)parallelism);
        }
        catch (ArgumentOutOfRangeException)
        {
            throw new KeyFileException(KeyFileError.Malformed, "Key file KDF parameters are invalid.");
        }

        var secret = new byte[ciphertextLength];
        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            (crypto ?? CryptoProviderSet.Default).Argon2id.DeriveKey(passphrase, salt, kdf, key);
            using var aead = new AesGcm(key, TagSize);
            aead.Decrypt(nonce, file.Slice(headerLength, secret.Length), file[^TagSize..], secret, file[..headerLength]);
            return secret;
        }
        catch (AuthenticationTagMismatchException)
        {
            CryptographicOperations.ZeroMemory(secret);
            throw new KeyFileException(KeyFileError.AuthenticationFailed, "Wrong passphrase or tampered key file.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Writes <paramref name="contents"/> atomically: a new temporary file in the same directory is written, flushed
    /// to disk and renamed over <paramref name="path"/>. On Unix the file is created with mode 0600. Directory entry
    /// durability after a power loss is best effort.
    /// </summary>
    public static async Task WriteAtomicAsync(string path, ReadOnlyMemory<byte> contents, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var fullPath = Path.GetFullPath(path);
        var temporary = Path.Combine(Path.GetDirectoryName(fullPath)!, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous | FileOptions.WriteThrough,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            await using (var stream = new FileStream(temporary, options))
            {
                await stream.WriteAsync(contents, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, fullPath, overwrite: true);
        }
        catch
        {
            TryDelete(temporary);
            throw;
        }
    }

    /// <summary>Reads key file bytes, refusing files larger than <paramref name="limits"/> allow.</summary>
    /// <exception cref="KeyFileException">The file exceeds the size limit.</exception>
    public static async Task<byte[]> ReadAsync(string path, KeyFileLimits? limits = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var maxLength = HeaderLength(MaxContentTypeLength) + (limits ?? KeyFileLimits.Default).MaxPayloadSize + TagSize;
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        if (stream.Length > maxLength)
        {
            throw new KeyFileException(KeyFileError.LimitsExceeded, "Key file exceeds the configured size limit.");
        }

        var buffer = new byte[stream.Length];
        await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer;
    }

    private static int HeaderLength(int contentTypeLength) => 12 + contentTypeLength + 12 + SaltSize + NonceSize + 4;

    private static bool IsValidContentType(string value)
    {
        if (value.Length is 0 or > MaxContentTypeLength || value[0] is < 'a' or > 'z')
        {
            return false;
        }

        foreach (var c in value)
        {
            if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
