using System.Security.Cryptography;
using System.Text;

using IT.Cryptography;
using IT.Identity;

namespace IT.Network.TestHarness;

/// <summary>
/// Holds the harness's post-quantum identity. The seed never leaves this class except as an encrypted key file.
/// </summary>
internal sealed class IdentitySession : IDisposable
{
    internal const string ContentType = "it.identity.primary.mldsa87";

    private readonly CryptoProviderSet _crypto;
    private readonly Lock _gate = new();
    private IdentityKey? _key;
    private bool _disposed;

    public IdentitySession(CryptoProviderSet? crypto = null) => _crypto = crypto ?? CryptoProviderSet.Default;

    public PeerId? PeerId => _key?.PeerId;

    /// <summary>The provider resolved for each algorithm, or "unavailable"; never fabricated.</summary>
    public IReadOnlyList<string> DescribeProviders() =>
        [.. Enum.GetValues<CryptoAlgorithm>().Select(a => $"{a}: {_crypto.GetProviderName(a) ?? "unavailable"}")];

    public void Generate() => Replace(IdentityKey.Generate(_crypto));

    /// <summary>
    /// Returns an independent copy of the identity key, owned by the caller, so a secure listener or session keeps a
    /// valid key even if this identity is later replaced or disposed.
    /// </summary>
    public IdentityKey CopyKey()
    {
        lock (_gate)
        {
            var key = _key ?? throw new InvalidOperationException("Generate or load a post-quantum identity first.");
            var seed = key.ExportSeed();
            try
            {
                return IdentityKey.FromSeed(key.PublicKey.Suite, seed, _crypto);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
    }

    public async Task SaveAsync(string path, string passphrase, CancellationToken cancellationToken)
    {
        var key = _key ?? throw new InvalidOperationException("Generate or load an identity first.");
        RequirePassphrase(passphrase);
        var seed = key.ExportSeed();
        try
        {
            var file = await Task.Run(() => WithPassphrase(passphrase, p => EncryptedKeyFile.Seal(seed, p, ContentType, crypto: _crypto)), cancellationToken)
                .ConfigureAwait(false);
            await EncryptedKeyFile.WriteAtomicAsync(path, file, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public async Task LoadAsync(string path, string passphrase, CancellationToken cancellationToken)
    {
        RequirePassphrase(passphrase);
        var file = await EncryptedKeyFile.ReadAsync(path, cancellationToken: cancellationToken).ConfigureAwait(false);
        var seed = await Task.Run(() => WithPassphrase(passphrase, p => EncryptedKeyFile.Open(file, p, ContentType, crypto: _crypto)), cancellationToken)
            .ConfigureAwait(false);
        try
        {
            Replace(IdentityKey.FromSeed(IdentitySuite.MLDsa87Sha512, seed, _crypto));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _key?.Dispose();
            _key = null;
        }
    }

    private static void RequirePassphrase(string passphrase)
    {
        if (string.IsNullOrEmpty(passphrase))
        {
            throw new ArgumentException("A passphrase is required.", nameof(passphrase));
        }
    }

    private static byte[] WithPassphrase(string passphrase, Func<byte[], byte[]> action)
    {
        var bytes = Encoding.UTF8.GetBytes(passphrase);
        try
        {
            return action(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    // Generation and loading finish on the thread pool, possibly after the window closed; never keep a key past Dispose.
    private void Replace(IdentityKey key)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                key.Dispose();
                throw new ObjectDisposedException(nameof(IdentitySession));
            }

            _key?.Dispose();
            _key = key;
        }
    }
}
