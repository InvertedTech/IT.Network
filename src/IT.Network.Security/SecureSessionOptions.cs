using IT.Identity.Trust;

namespace IT.Network.Security;

/// <summary>Per-session policy and limits. Defaults are conservative; they are not tuned production thresholds.</summary>
public sealed record SecureSessionOptions
{
    /// <summary>Default options.</summary>
    public static SecureSessionOptions Default { get; } = new();

    /// <summary>Decides whether the authenticated peer is accepted. Defaults to <see cref="PeerTrustProviders.Open"/>.</summary>
    public IPeerTrustProvider TrustProvider { get; init; } = PeerTrustProviders.Open;

    /// <summary>Application-defined, unauthenticated contact name passed to the trust provider.</summary>
    public string? ContactName { get; init; }

    /// <summary>Maximum time for the whole handshake, including trust evaluation. Default 30 seconds.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Maximum bytes accepted from the peer before the handshake completes. Default 256 KiB; a mutual ML-DSA-87
    /// handshake needs about 20 KiB.
    /// </summary>
    public int MaxHandshakeBytes { get; init; } = 256 * 1024;

    /// <summary>
    /// Maximum consecutive bytes accepted after the handshake that yield no application data (post-handshake messages,
    /// empty records). Bytes of a partially received application data record count until it completes, so the minimum
    /// is 64 KiB: one maximum-size TLS record plus a transport read buffer. Default 256 KiB.
    /// </summary>
    public int MaxControlBytes { get; init; } = 256 * 1024;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(TrustProvider);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(HandshakeTimeout, TimeSpan.Zero, nameof(HandshakeTimeout));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxHandshakeBytes, 16 * 1024, nameof(MaxHandshakeBytes));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxControlBytes, 64 * 1024, nameof(MaxControlBytes));
    }
}
