using IT.Identity.Trust;

namespace IT.Network.Security;

/// <summary>Negotiated session parameters, for diagnostics and policy checks.</summary>
/// <param name="ProviderName">The provider that established the session.</param>
/// <param name="ProtocolVersion">Wire protocol version, for example <c>TLS 1.3</c>.</param>
/// <param name="ApplicationProtocol">Negotiated application protocol identifier (ALPN).</param>
/// <param name="CipherSuite">Record protection suite.</param>
/// <param name="KeyExchangeGroup">Hybrid key exchange group.</param>
/// <param name="SignatureScheme">Signature scheme used by both peers.</param>
public sealed record SecureSessionParameters(
    string ProviderName,
    string ProtocolVersion,
    string ApplicationProtocol,
    string CipherSuite,
    string KeyExchangeGroup,
    string SignatureScheme);

/// <summary>
/// An established, mutually authenticated secure session. Instances are only created by a completed
/// <see cref="ISecureSessionProvider"/> handshake. The stream supports one concurrent reader and one concurrent writer.
/// </summary>
public abstract class SecureSession : Stream
{
    /// <summary>Creates a session.</summary>
    protected SecureSession(AuthenticatedPeer peer, PeerTrustResult trust, SecureSessionParameters parameters, bool isInitiator)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(parameters);
        if (trust.Level == TrustLevel.Rejected)
        {
            throw new ArgumentException("A rejected peer cannot have a session.", nameof(trust));
        }

        Peer = peer;
        Trust = trust;
        Parameters = parameters;
        IsInitiator = isInitiator;
    }

    /// <summary>The authenticated remote peer.</summary>
    public AuthenticatedPeer Peer { get; }

    /// <summary>The trust decision made during the handshake.</summary>
    public PeerTrustResult Trust { get; }

    /// <summary>Negotiated parameters.</summary>
    public SecureSessionParameters Parameters { get; }

    /// <summary>True if this side initiated the session.</summary>
    public bool IsInitiator { get; }

    /// <summary>
    /// True if the session was established by resuming with a <see cref="ResumptionTicket"/>: a fresh hybrid key exchange
    /// authenticated by the ticket's pre-shared key rather than by new signatures.
    /// </summary>
    public bool IsResumed { get; protected init; }

    /// <summary>On a resumed responder session, the context the ticket was issued with; otherwise empty.</summary>
    public ReadOnlyMemory<byte> ResumptionContext { get; protected init; }

    /// <summary>Symmetric key updates sent by this side, including automatic ones and responses to peer requests.</summary>
    public abstract long KeyUpdatesSent { get; }

    /// <summary>Symmetric key updates received from the peer.</summary>
    public abstract long KeyUpdatesReceived { get; }

    /// <summary>
    /// Rotates the symmetric traffic keys now and asks the peer to rotate its sending keys too. This is not a fresh
    /// hybrid key establishment. Sessions also rekey automatically according to <see cref="SecureSessionOptions"/>.
    /// </summary>
    public abstract ValueTask UpdateKeysAsync(CancellationToken cancellationToken = default);

    /// <inheritdoc />
    public sealed override bool CanSeek => false;

    /// <inheritdoc />
    public sealed override long Length => throw new NotSupportedException();

    /// <inheritdoc />
    public sealed override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <inheritdoc />
    public sealed override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc />
    public sealed override void SetLength(long value) => throw new NotSupportedException();
}
