using System.Security.Cryptography;
using IT.Cryptography;

namespace IT.Identity.Tests;

public sealed class EncryptedKeyFileTests
{
    private const string ContentType = "it.identity.primary.mldsa87";

    // Cheap parameters keep the per-byte tamper sweep fast; Default_parameters_round_trip covers the real defaults.
    private static readonly KeyFileLimits FastLimits = KeyFileLimits.Default with { MinIterations = 1, MinMemoryKiB = 8 };
    private static readonly Argon2idParameters FastKdf = new(iterations: 1, memoryKiB: 64, parallelism: 1);
    private static readonly byte[] Passphrase = "correct horse battery staple"u8.ToArray();

    private static byte[] SealFast(ReadOnlySpan<byte> secret) => EncryptedKeyFile.Seal(secret, Passphrase, ContentType, FastKdf, FastLimits);

    private static KeyFileError OpenError(byte[] file, byte[]? passphrase = null, string contentType = ContentType, KeyFileLimits? limits = null) =>
        Assert.Throws<KeyFileException>(() => EncryptedKeyFile.Open(file, passphrase ?? Passphrase, contentType, limits ?? FastLimits)).Error;

    [Fact]
    public void Round_trips_with_fresh_salt_and_nonce()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var first = SealFast(secret);
        var second = SealFast(secret);
        Assert.Equal("ITNETKEY"u8.ToArray(), first[..8]);
        Assert.NotEqual(first, second);
        Assert.Equal(secret, EncryptedKeyFile.Open(first, Passphrase, ContentType, FastLimits));
        Assert.Equal(secret, EncryptedKeyFile.Open(second, Passphrase, ContentType, FastLimits));
        Assert.Empty(EncryptedKeyFile.Open(SealFast([]), Passphrase, ContentType, FastLimits));
    }

    [Fact]
    public void Opens_files_from_an_independent_implementation()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Vectors", "keyfile-v1.json");
        using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(path));
        var cases = document.RootElement.GetProperty("cases").EnumerateArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var vector in cases)
        {
            byte[] Hex(string name) => Convert.FromHexString(vector.GetProperty(name).GetString()!);
            var opened = EncryptedKeyFile.Open(Hex("file"), Hex("passphrase"), vector.GetProperty("contentType").GetString()!, FastLimits);
            Assert.Equal(Hex("secret"), opened);
        }
    }

    [Fact]
    public void Default_parameters_round_trip()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var file = EncryptedKeyFile.Seal(secret, Passphrase, ContentType);
        Assert.Equal(secret, EncryptedKeyFile.Open(file, Passphrase, ContentType));
        Assert.Equal(KeyFileError.AuthenticationFailed, Assert.Throws<KeyFileException>(() => EncryptedKeyFile.Open(file, "wrong"u8, ContentType)).Error);
    }

    [Fact]
    public void Wrong_passphrase_is_rejected()
    {
        var file = SealFast(RandomNumberGenerator.GetBytes(32));
        Assert.Equal(KeyFileError.AuthenticationFailed, OpenError(file, "correct horse battery stapler"u8.ToArray()));
        Assert.Equal(KeyFileError.AuthenticationFailed, OpenError(file, []));
    }

    [Fact]
    public void Every_single_bit_flip_is_rejected()
    {
        var file = SealFast(RandomNumberGenerator.GetBytes(32));
        for (var index = 0; index < file.Length; index++)
        {
            foreach (var mask in new byte[] { 0x01, 0x80 })
            {
                var tampered = (byte[])file.Clone();
                tampered[index] ^= mask;
                Assert.Throws<KeyFileException>(() => EncryptedKeyFile.Open(tampered, Passphrase, ContentType, FastLimits));
            }
        }
    }

    [Fact]
    public void Truncation_and_trailing_data_are_rejected()
    {
        var file = SealFast(RandomNumberGenerator.GetBytes(32));
        for (var length = 0; length < file.Length; length++)
        {
            Assert.Throws<KeyFileException>(() => EncryptedKeyFile.Open(file.AsSpan(0, length), Passphrase, ContentType, FastLimits));
        }

        Assert.Equal(KeyFileError.Malformed, OpenError([.. file, 0]));
    }

    [Fact]
    public void Header_fields_are_checked_before_key_derivation()
    {
        var file = SealFast(RandomNumberGenerator.GetBytes(32));

        var version = (byte[])file.Clone();
        version[8] = 2;
        Assert.Equal(KeyFileError.Unsupported, OpenError(version));

        Assert.Equal(KeyFileError.ContentTypeMismatch, OpenError(file, contentType: "it.identity.device.mldsa87"));
        Assert.Equal(KeyFileError.LimitsExceeded, OpenError(file, limits: FastLimits with { MaxMemoryKiB = 32 }));
        Assert.Equal(KeyFileError.LimitsExceeded, OpenError(file, limits: FastLimits with { MaxPayloadSize = 31 }));
        Assert.Equal(KeyFileError.Malformed, OpenError("NOTAKEYFILE!"u8.ToArray()));
    }

    [Fact]
    public void Sealing_validates_arguments()
    {
        var secret = new byte[32];
        Assert.Throws<ArgumentOutOfRangeException>(() => EncryptedKeyFile.Seal(secret, Passphrase, ContentType, FastKdf));
        Assert.Throws<ArgumentOutOfRangeException>(() => EncryptedKeyFile.Seal(secret, Passphrase, ContentType, new Argon2idParameters(17, 64, 1), FastLimits));
        Assert.Throws<ArgumentException>(() => EncryptedKeyFile.Seal(new byte[65 * 1024], Passphrase, ContentType, FastKdf, FastLimits));
        foreach (var contentType in new[] { "", "Identity", "1abc", "a b", "a_b", new string('a', 65) })
        {
            Assert.Throws<ArgumentException>(() => EncryptedKeyFile.Seal(secret, Passphrase, contentType, FastKdf, FastLimits));
        }
    }

    [Fact]
    public async Task Atomic_write_replaces_the_file_and_leaves_no_temporaries()
    {
        var directory = Directory.CreateTempSubdirectory("itnet-keyfile-");
        try
        {
            var path = Path.Combine(directory.FullName, "identity.key");
            var first = SealFast(RandomNumberGenerator.GetBytes(32));
            var second = SealFast(RandomNumberGenerator.GetBytes(32));

            await EncryptedKeyFile.WriteAtomicAsync(path, first, TestContext.Current.CancellationToken);
            Assert.Equal(first, await EncryptedKeyFile.ReadAsync(path, cancellationToken: TestContext.Current.CancellationToken));
            await EncryptedKeyFile.WriteAtomicAsync(path, second, TestContext.Current.CancellationToken);
            Assert.Equal(second, await EncryptedKeyFile.ReadAsync(path, cancellationToken: TestContext.Current.CancellationToken));
            Assert.Equal(["identity.key"], directory.GetFiles().Select(f => f.Name));

            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            }

            using var cancelled = new CancellationTokenSource();
            await cancelled.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => EncryptedKeyFile.WriteAtomicAsync(path, first, cancelled.Token));
            Assert.Equal(second, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
            Assert.Equal(["identity.key"], directory.GetFiles().Select(f => f.Name));

            var large = Path.Combine(directory.FullName, "large.key");
            await File.WriteAllBytesAsync(large, new byte[200], TestContext.Current.CancellationToken);
            var error = await Assert.ThrowsAsync<KeyFileException>(() => EncryptedKeyFile.ReadAsync(large, FastLimits with { MaxPayloadSize = 16 }, TestContext.Current.CancellationToken));
            Assert.Equal(KeyFileError.LimitsExceeded, error.Error);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
