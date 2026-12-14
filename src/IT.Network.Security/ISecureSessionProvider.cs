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
    /// Runs the responder handshake on <paramref name="transport"/> and authenticates the initiator. The session takes
    /// ownership of the transport, which is disposed if the handshake fails.
    /// </summary>
    /// <exception cref="SecureSessionException">The handshake failed, timed out, was refused by a limit, or the peer was rejected.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    Task<SecureSession> AcceptAsync(Stream transport, IdentityKey localIdentity, SecureSessionOptions? options = null, CancellationToken cancellationToken = default);
}
