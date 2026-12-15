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

    /// <summary>
    /// Symmetric rekey (TLS 1.3 KeyUpdate) after this much time with data sent since the last key update. Default 15
    /// minutes, the proposed threshold in docs/03-security.md; not an approved production default.
    /// </summary>
    public TimeSpan SymmetricRekeyInterval { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Symmetric rekey after this many plaintext bytes sent with the current keys. Default 1 GiB, the proposed threshold
    /// in docs/03-security.md. At most 16 GiB, well below the RFC 8446 AES-256-GCM limit of 2^24.5 full-size records.
    /// </summary>
    public long SymmetricRekeyBytes { get; init; } = 1L << 30;

    /// <summary>
    /// Opaque key for the remote transport endpoint (for example an IP address or a transport public key), used by
    /// providers for per-endpoint handshake rate limits and temporary blocking of abusive endpoints. Null applies only
    /// global limits. Not authenticated. Use a value the remote side cannot cheaply vary: an IP address without the port
    /// (a new source port per attempt would otherwise evade the per-endpoint limits).
    /// </summary>
    public string? RemoteEndpoint { get; init; }

    /// <summary>
    /// Responder only: the store of tickets this side issued. When set, an initiator presenting an outstanding, unexpired
    /// ticket from the store resumes with it (TLS 1.3 PSK with a fresh hybrid key exchange); otherwise the full
    /// certificate handshake runs. Null (default) never accepts resumption.
    /// </summary>
    public ResumptionTicketStore? ResumptionTickets { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(TrustProvider);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(HandshakeTimeout, TimeSpan.Zero, nameof(HandshakeTimeout));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxHandshakeBytes, 16 * 1024, nameof(MaxHandshakeBytes));
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxControlBytes, 64 * 1024, nameof(MaxControlBytes));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(SymmetricRekeyInterval, TimeSpan.Zero, nameof(SymmetricRekeyInterval));
        ArgumentOutOfRangeException.ThrowIfLessThan(SymmetricRekeyBytes, 64 * 1024, nameof(SymmetricRekeyBytes));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(SymmetricRekeyBytes, 16L << 30, nameof(SymmetricRekeyBytes));
    }
}
