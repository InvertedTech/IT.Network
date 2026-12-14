namespace IT.HyperDHT.Native;

/// <summary>Creation parameters mapped onto <c>hyperdht_opts_t</c> or <c>hyperdht_create_bootstrapper</c>.</summary>
internal sealed class HyperDhtNativeConfig
{
    /// <summary>Bind interface (IPv4). <see langword="null"/> binds 0.0.0.0. Required for a bootstrapper.</summary>
    public string? Host { get; init; }

    /// <summary>UDP port; 0 picks an ephemeral port. Must be non-zero for a bootstrapper.</summary>
    public ushort Port { get; init; }

    /// <summary>Maps to <c>ephemeral = 0</c> (JS <c>ephemeral: false</c>): skip adaptive mode and run persistent.</summary>
    public bool ForcePersistent { get; init; }

    /// <summary>Seeds the three public HyperDHT nodes when <see cref="BootstrapNodes"/> is empty.</summary>
    public bool UsePublicBootstrap { get; init; }

    /// <summary>"host:port" bootstrap entries. Takes precedence over <see cref="UsePublicBootstrap"/>.</summary>
    public IReadOnlyList<string> BootstrapNodes { get; init; } = [];

    /// <summary>Stream keep-alive in milliseconds; <see langword="null"/> keeps the native default, 0 disables it.</summary>
    public ulong? ConnectionKeepAliveMilliseconds { get; init; }

    /// <summary>Creates the node with <c>hyperdht_create_bootstrapper</c> (fixed host and port, no upstream bootstrap).</summary>
    public bool Bootstrapper { get; init; }

    /// <summary>
    /// Bootstrapper only: IPv4 bind address passed as <c>opts.host</c> (IT.Network fork). <see langword="null"/> binds
    /// <see cref="Host"/>, the advertised address.
    /// </summary>
    public string? BootstrapperBindHost { get; init; }
}
