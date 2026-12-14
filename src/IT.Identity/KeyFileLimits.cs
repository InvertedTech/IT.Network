using IT.Cryptography;

namespace IT.Identity;

/// <summary>
/// Bounds applied when writing and reading encrypted key files. Upper bounds protect readers from files that would
/// exhaust memory or CPU; lower bounds stop writers from producing weakly protected files.
/// </summary>
/// <remarks>Proposal, not frozen: the default values are recorded in docs/STATUS.md for owner review.</remarks>
public sealed record KeyFileLimits
{
    /// <summary>Default limits.</summary>
    public static KeyFileLimits Default { get; } = new();

    /// <summary>Default write parameters: RFC 9106 section 4 second recommended option (t=3, m=64 MiB, p=4).</summary>
    public static Argon2idParameters DefaultKdf { get; } = new(iterations: 3, memoryKiB: 64 * 1024, parallelism: 4);

    /// <summary>Minimum Argon2id iterations when writing. Default 2.</summary>
    public int MinIterations { get; init; } = 2;

    /// <summary>Minimum Argon2id memory when writing, in KiB. Default 19 MiB.</summary>
    public int MinMemoryKiB { get; init; } = 19 * 1024;

    /// <summary>Maximum Argon2id iterations accepted. Default 16.</summary>
    public int MaxIterations { get; init; } = 16;

    /// <summary>Maximum Argon2id memory accepted, in KiB. Default 1 GiB.</summary>
    public int MaxMemoryKiB { get; init; } = 1024 * 1024;

    /// <summary>Maximum Argon2id parallelism accepted. Default 16.</summary>
    public int MaxParallelism { get; init; } = 16;

    /// <summary>Maximum secret payload size in bytes. Default 64 KiB.</summary>
    public int MaxPayloadSize { get; init; } = 64 * 1024;

    internal bool Allows(Argon2idParameters kdf) =>
        kdf.Iterations <= MaxIterations && kdf.MemoryKiB <= MaxMemoryKiB && kdf.Parallelism <= MaxParallelism;

    internal bool MeetsMinimum(Argon2idParameters kdf) => kdf.Iterations >= MinIterations && kdf.MemoryKiB >= MinMemoryKiB;
}
