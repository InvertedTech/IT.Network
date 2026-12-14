namespace IT.Cryptography;

/// <summary>Argon2id version 0x13 (RFC 9106).</summary>
public interface IArgon2id
{
    /// <summary>Name of the provider implementing this algorithm.</summary>
    string ProviderName { get; }

    /// <summary>Derives <paramref name="destination"/>.Length bytes from a password.</summary>
    void DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, Argon2idParameters parameters, Span<byte> destination);
}

/// <summary>Argon2id cost parameters. Callers parsing untrusted files must also apply their own upper bounds.</summary>
public sealed record Argon2idParameters
{
    /// <summary>Minimum salt length accepted, in bytes (RFC 9106 recommends 16).</summary>
    public const int MinSaltSize = 16;

    /// <summary>Minimum output length, in bytes (RFC 9106).</summary>
    public const int MinOutputSize = 4;

    /// <summary>Creates validated parameters.</summary>
    /// <exception cref="ArgumentOutOfRangeException">A value is outside the RFC 9106 domain.</exception>
    public Argon2idParameters(int iterations, int memoryKiB, int parallelism)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(parallelism, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(parallelism, 0xFFFFFF);
        ArgumentOutOfRangeException.ThrowIfLessThan(memoryKiB, 8 * parallelism);
        Iterations = iterations;
        MemoryKiB = memoryKiB;
        Parallelism = parallelism;
    }

    /// <summary>Number of passes (t).</summary>
    public int Iterations { get; }

    /// <summary>Memory size in KiB (m).</summary>
    public int MemoryKiB { get; }

    /// <summary>Degree of parallelism (p).</summary>
    public int Parallelism { get; }
}
