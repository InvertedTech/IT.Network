using IT.Identity;

namespace IT.Network.Security;

/// <summary>
/// Establishes mandatory authenticated, hybrid post-quantum secure sessions over a transport stream. There is no
/// classical fallback: a peer that cannot complete the provider's handshake never gets a <see cref="SecureSession"/>.
/// </summary>
public interface ISecureSessionProvider
{
    /// <summary>Provider name, for diagnostics.</summary>
    string Name { get; }

    /// <summary>
    /// Runs the initiator handshake on <paramref name="transport"/> and authenticates the responder as
    /// <paramref name="expectedPeer"/>. The session takes ownership of the transport, which is disposed if the handshake
    /// fails.
    /// </summary>
    /// <exception cref="SecureSessionException">The handshake failed, timed out, was refused by a limit, or the peer was rejected.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    Task<SecureSession> ConnectAsync(Stream transport, IdentityKey localIdentity, PeerId expectedPeer, SecureSessionOptions? options = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Runs the initiator handshake on <paramref name="transport"/> without pinning the responder's identity: any peer
    /// that completes the same mandatory PQC handshake with a valid identity is authenticated, and
    /// <see cref="SecureSessionOptions.TrustProvider"/> alone decides whether it is admitted. Use this only when the
    /// responder's identity is not known in advance (for example peers found through a swarm topic), and use a trust
    /// provider that is not <see cref="IT.Identity.Trust.PeerTrustProviders.Open"/> unless any identity is acceptable. The
    /// initiator's certificate is disclosed to whoever answers. The session takes ownership of the transport, which is
    /// disposed if the handshake fails.
    /// </summary>
    /// <exception cref="SecureSessionException">The handshake failed, timed out, was refused by a limit, or the peer was rejected.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    Task<SecureSession> ConnectToAnyPeerAsync(Stream transport, IdentityKey localIdentity, SecureSessionOptions? options = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Runs the responder handshake on <paramref name="transport"/> and authenticates the initiator. The session takes
    /// ownership of the transport, which is disposed if the handshake fails.
    /// </summary>
    /// <exception cref="SecureSessionException">The handshake failed, timed out, was refused by a limit, or the peer was rejected.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    Task<SecureSession> AcceptAsync(Stream transport, IdentityKey localIdentity, SecureSessionOptions? options = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Runs the initiator handshake on <paramref name="transport"/> resuming with <paramref name="ticket"/>, which is
    /// consumed whether or not the handshake succeeds. The new session performs a fresh hybrid key exchange and is
    /// authenticated by the ticket's key; the responder is <see cref="ResumptionTicket.Issuer"/>. No early data is sent.
    /// The session takes ownership of the transport, which is disposed if the handshake fails.
    /// </summary>
    /// <exception cref="SecureSessionException">
    /// <see cref="SecureSessionError.ResumptionRejected"/> if the ticket was used, expired or refused by the responder;
    /// other errors as for <see cref="ConnectAsync"/>.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    Task<SecureSession> ResumeAsync(Stream transport, IdentityKey localIdentity, ResumptionTicket ticket, SecureSessionOptions? options = null, CancellationToken cancellationToken = default);
}
