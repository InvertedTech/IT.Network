using System.Security.Cryptography;

using IT.HyperDHT.Native;
using IT.HyperDHT.Native.Interop;

namespace IT.HyperDHT;

/// <summary>
/// An Ed25519 transport key pair for the raw HyperDHT network. The secret key is held in a pinned buffer and zeroed on
/// <see cref="Dispose"/>.
/// </summary>
/// <remarks>
/// Transport keys are classical (not post-quantum) and must be independently random: <see cref="Generate"/> draws a
/// 32-byte seed from <see cref="RandomNumberGenerator"/>. Never derive them from a long-term PQC identity. Persist a key
/// pair with <see cref="ExportSeed"/> and restore it with <see cref="FromSeed"/> or <see cref="FromSecretKey"/>.
/// Instances are not thread-safe for concurrent use and disposal.
/// </remarks>
public sealed class HyperDhtKeyPair : IDisposable
{
    /// <summary>The length of a public key in bytes.</summary>
    public const int PublicKeyLength = 32;

    /// <summary>The length of a seed in bytes.</summary>
    public const int SeedLength = 32;

    /// <summary>The length of a secret key (seed followed by public key) in bytes.</summary>
    public const int SecretKeyLength = 64;

    private readonly byte[] _publicKey;
    private readonly byte[] _secretKey; // pinned; seed | public key
    private bool _disposed;

    private HyperDhtKeyPair(byte[] publicKey, byte[] secretKey)
    {
        _publicKey = publicKey;
        _secretKey = secretKey;
    }

    /// <summary>The 32-byte public key. Safe to share.</summary>
    public ReadOnlyMemory<byte> PublicKey => _publicKey;

    /// <summary>Generates a new key pair from a fresh random seed.</summary>
    /// <exception cref="Native.HyperDhtNativeUnavailableException">The native library could not be loaded.</exception>
    public static HyperDhtKeyPair Generate()
    {
        Span<byte> seed = stackalloc byte[SeedLength];
        RandomNumberGenerator.Fill(seed);
        try
        {
            return FromSeed(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Derives the key pair for a 32-byte seed (for example one previously exported with <see cref="ExportSeed"/>).</summary>
    /// <param name="seed">The 32-byte seed. It is not retained.</param>
    /// <exception cref="ArgumentException"><paramref name="seed"/> is not 32 bytes.</exception>
    public static unsafe HyperDhtKeyPair FromSeed(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != SeedLength)
        {
            throw new ArgumentException($"The seed must be {SeedLength} bytes.", nameof(seed));
        }

        HyperDhtNativeLibrary.EnsureLoaded();
        var publicKey = new byte[PublicKeyLength];
        var secretKey = GC.AllocateUninitializedArray<byte>(SecretKeyLength, pinned: true);
        hyperdht_keypair_t native;
        fixed (byte* seedPtr = seed)
        {
            HyperDhtNative.hyperdht_keypair_from_seed(&native, seedPtr);
        }

        try
        {
            ((ReadOnlySpan<byte>)native.public_key).CopyTo(publicKey);
            ((ReadOnlySpan<byte>)native.secret_key).CopyTo(secretKey);
        }
        finally
        {
            HyperDhtNative.hyperdht_keypair_zero(&native);
        }

        return new HyperDhtKeyPair(publicKey, secretKey);
    }

    /// <summary>
    /// Imports a 64-byte libsodium-format secret key (seed followed by public key). The public half is re-derived from
    /// the seed and must match.
    /// </summary>
    /// <param name="secretKey">The 64-byte secret key. It is not retained.</param>
    /// <exception cref="ArgumentException">The length is wrong or the public half does not match the seed.</exception>
    public static HyperDhtKeyPair FromSecretKey(ReadOnlySpan<byte> secretKey)
    {
        if (secretKey.Length != SecretKeyLength)
        {
            throw new ArgumentException($"The secret key must be {SecretKeyLength} bytes.", nameof(secretKey));
        }

        var keyPair = FromSeed(secretKey[..SeedLength]);
        if (!CryptographicOperations.FixedTimeEquals(keyPair._publicKey, secretKey[SeedLength..]))
        {
            keyPair.Dispose();
            throw new ArgumentException("The public half of the secret key does not match its seed.", nameof(secretKey));
        }

        return keyPair;
    }

    /// <summary>Copies the 32-byte seed, which fully determines the key pair. Treat the output as secret.</summary>
    /// <param name="destination">At least 32 bytes.</param>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public void ExportSeed(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _secretKey.AsSpan(0, SeedLength).CopyTo(destination);
    }

    /// <summary>Copies the 64-byte secret key (seed followed by public key). Treat the output as secret.</summary>
    /// <param name="destination">At least 64 bytes.</param>
    /// <exception cref="ObjectDisposedException">The key pair has been disposed.</exception>
    public void ExportSecretKey(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _secretKey.CopyTo(destination);
    }

    /// <summary>Zeroes the secret key. Idempotent.</summary>
    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_secretKey);
    }

    /// <summary>Fills a native key pair; the caller must zero it with <c>hyperdht_keypair_zero</c> after use.</summary>
    internal unsafe void CopyTo(hyperdht_keypair_t* native)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _publicKey.CopyTo((Span<byte>)native->public_key);
        _secretKey.CopyTo((Span<byte>)native->secret_key);
    }
}
