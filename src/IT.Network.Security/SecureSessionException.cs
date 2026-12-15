namespace IT.Network.Security;

/// <summary>Why a secure session failed.</summary>
public enum SecureSessionError
{
    /// <summary>The handshake failed (protocol error, unsupported or downgraded parameters, malformed input, or bad signature).</summary>
    HandshakeFailed,

    /// <summary>The peer authenticated with a different identity than expected, or presented an unacceptable certificate.</summary>
    PeerIdentityMismatch,

    /// <summary>The peer authenticated but the trust provider rejected it.</summary>
    PeerRejected,

    /// <summary>The handshake did not complete within <see cref="SecureSessionOptions.HandshakeTimeout"/>.</summary>
    HandshakeTimeout,

    /// <summary>The provider's concurrent handshake limit was reached.</summary>
    TooManyHandshakes,

    /// <summary>The peer exceeded a size limit.</summary>
    LimitExceeded,

    /// <summary>The transport closed without a secure close, so data may have been truncated.</summary>
    Truncated,

    /// <summary>The session failed after the handshake (for example a record failed authentication).</summary>
    SessionFailed,

    /// <summary>An inbound handshake was refused by a rate limit before any protocol processing.</summary>
    RateLimited,

    /// <summary>An inbound handshake was refused because the remote endpoint is temporarily blocked after repeated failures.</summary>
    EndpointBlocked,

    /// <summary>
    /// A resumption was refused: the ticket was expired, already used, unknown to the responder, or the responder did not
    /// accept it. The logical session cannot be resumed; a new one must be established.
    /// </summary>
    ResumptionRejected,
}

/// <summary>A secure session failure. Messages contain no secrets.</summary>
public sealed class SecureSessionException : IOException
{
    /// <summary>Creates an exception.</summary>
    public SecureSessionException(SecureSessionError error, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
    }

    /// <summary>The failure category.</summary>
    public SecureSessionError Error { get; }
}
