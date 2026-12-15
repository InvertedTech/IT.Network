using IT.Network.Security;
using Microsoft.Extensions.Logging;

namespace IT.Network.Multiplexing;

/// <summary>
/// Responder side of <see cref="ResumableSession"/>: receives each authenticated transport, starts new logical sessions
/// and attaches replacement transports to suspended ones. Replacement transports must authenticate the same peer; a
/// transport established by resumption must carry a ticket issued for that logical session.
/// </summary>
public sealed class ResumableSessionListener : IAsyncDisposable
{
    private readonly Lock _sync = new();
    private readonly List<ResumableSession> _sessions = [];
    private readonly ResumableSessionOptions _options;
    private readonly ResumptionTicketStore? _tickets;
    private readonly ILogger<ResumableSession>? _logger;
    private bool _disposed;

    /// <summary>Creates a listener.</summary>
    /// <param name="tickets">
    /// The store also configured as <see cref="SecureSessionOptions.ResumptionTickets"/> on the responder, so initiators
    /// receive a ticket on every transport; null disables ticket issuance (initiators reconnect with full handshakes).
    /// </param>
    /// <param name="options">Session bounds.</param>
    /// <param name="maxSessions">Maximum concurrent logical sessions; further new sessions are rejected.</param>
    /// <param name="logger">Optional logger.</param>
    public ResumableSessionListener(ResumptionTicketStore? tickets = null, ResumableSessionOptions? options = null, int maxSessions = 1024, ILogger<ResumableSession>? logger = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxSessions, 1);
        _options = options ?? ResumableSessionOptions.Default;
        _options.Validate();
        _tickets = tickets;
        MaxSessions = maxSessions;
        _logger = logger;
    }

    /// <summary>Maximum concurrent logical sessions.</summary>
    public int MaxSessions { get; }

    /// <summary>Logical sessions currently open or suspended.</summary>
    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _sessions.Count;
            }
        }
    }

    /// <summary>
    /// Reads the initiator's hello on a newly accepted secure transport. Returns the new logical session, or null when the
    /// transport was attached to an existing (suspended or migrating) session. The listener owns the transport afterwards.
    /// </summary>
    /// <exception cref="ResumableSessionException">
    /// The hello was malformed or late, the session is unknown, the peer does not match, or the limit is reached. The
    /// transport is closed.
    /// </exception>
    public async Task<ResumableSession?> AcceptAsync(SecureSession transport, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        if (transport.IsInitiator)
        {
            throw new ArgumentException("The listener accepts responder transports.", nameof(transport));
        }

        try
        {
            var hello = await ResumableSession.ReadHelloAsync(transport, _options.HelloTimeout, cancellationToken).ConfigureAwait(false);
            if (hello.Kind == 0)
            {
                if (transport.IsResumed)
                {
                    throw new ResumableSessionException(ResumableSessionError.ProtocolViolation, "A resumed transport cannot start a new logical session.");
                }

                lock (_sync)
                {
                    ObjectDisposedException.ThrowIf(_disposed, this);
                    if (_sessions.Count >= MaxSessions || _sessions.Exists(s => s.MatchesId(hello.Id)))
                    {
                        throw new ResumableSessionException(ResumableSessionError.HandshakeFailed, "The logical session limit is reached or the id is in use.");
                    }
                }

                var session = await ResumableSession.AcceptNewAsync(transport, hello.Id, _options, _tickets, Remove, _logger, cancellationToken).ConfigureAwait(false);
                lock (_sync)
                {
                    if (!_disposed && session.State != ResumableSessionState.Closed)
                    {
                        _sessions.Add(session);
                        return session;
                    }
                }

                await session.DisposeAsync().ConfigureAwait(false);
                throw new ObjectDisposedException(nameof(ResumableSessionListener));
            }

            if (hello.Kind != 1)
            {
                throw new ResumableSessionException(ResumableSessionError.ProtocolViolation, "Unexpected hello kind.");
            }

            ResumableSession? existing;
            lock (_sync)
            {
                existing = _sessions.Find(s => s.MatchesId(hello.Id));
            }

            if (existing is null || (transport.IsResumed && !existing.MatchesId(transport.ResumptionContext.Span)))
            {
                await ResumableSession.RejectAsync(transport, hello.Id, cancellationToken).ConfigureAwait(false);
                throw new ResumableSessionException(ResumableSessionError.SessionUnknown, "Unknown logical session, or the resumption ticket was issued for another session.");
            }

            await existing.AcceptResumeAsync(transport, hello.Offset, cancellationToken).ConfigureAwait(false);
            return null;
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Closes every logical session.</summary>
    public async ValueTask DisposeAsync()
    {
        ResumableSession[] sessions;
        lock (_sync)
        {
            _disposed = true;
            sessions = [.. _sessions];
        }

        foreach (var session in sessions)
        {
            await session.DisposeAsync().ConfigureAwait(false);
        }
    }

    private void Remove(ResumableSession session)
    {
        lock (_sync)
        {
            _sessions.Remove(session);
        }
    }
}
