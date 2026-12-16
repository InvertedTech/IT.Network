using System.Buffers.Binary;
using System.Security.Cryptography;
using IT.Identity.Trust;
using IT.Network.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Multiplexing;

/// <summary>Lifecycle of a <see cref="ResumableSession"/>.</summary>
public enum ResumableSessionState
{
    /// <summary>A secure transport is attached and bytes flow.</summary>
    Connected,

    /// <summary>
    /// The transport was lost. Writes are buffered (and then wait) while the initiator reconnects within the recovery window.
    /// </summary>
    Suspended,

    /// <summary>The logical session ended: closed by either side, or recovery failed.</summary>
    Closed,
}

/// <summary>Why a <see cref="ResumableSession"/> failed.</summary>
public enum ResumableSessionError
{
    /// <summary>No transport was re-established within the recovery window. Unacknowledged bytes may not have arrived.</summary>
    RecoveryWindowExpired,

    /// <summary>The responder does not know the logical session (for example after a restart); it cannot be recovered.</summary>
    SessionUnknown,

    /// <summary>The peer violated the recovery protocol (gap, out-of-range acknowledgement, malformed record).</summary>
    ProtocolViolation,

    /// <summary>A replacement transport authenticated a different peer than the logical session.</summary>
    PeerMismatch,

    /// <summary>The handshake on a transport did not complete in time or the transport closed during it.</summary>
    HandshakeFailed,
}

/// <summary>A <see cref="ResumableSession"/> failure. It is an <see cref="IOException"/> so stream users see a transport error.</summary>
public sealed class ResumableSessionException : IOException
{
    /// <summary>Creates the exception.</summary>
    public ResumableSessionException(ResumableSessionError error, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
    }

    /// <summary>The failure kind.</summary>
    public ResumableSessionError Error { get; }
}

/// <summary>Bounds and timing for <see cref="ResumableSession"/>. Defaults are the Phase 7 owner-approved values.</summary>
public sealed class ResumableSessionOptions
{
    /// <summary>Shared default options.</summary>
    public static ResumableSessionOptions Default { get; } = new();

    /// <summary>How long a suspended session waits for a new transport before failing. Default 30 seconds.</summary>
    public TimeSpan RecoveryWindow { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Bytes written but not yet acknowledged by the peer, per session. Writes wait when it is full. Default 8 MiB.
    /// </summary>
    public int MaxUnackedBytes { get; init; } = 8 * 1024 * 1024;

    /// <summary>
    /// Per-channel bound: a <see cref="MuxStream"/> over a resumable session never has more than this many bytes in flight,
    /// whatever window the peer advertises. Default 1 MiB.
    /// </summary>
    public int MaxUnackedBytesPerChannel { get; init; } = 1024 * 1024;

    /// <summary>Received bytes buffered before the reader consumes them; reading the transport pauses when full. Default 8 MiB.</summary>
    public int MaxReceiveBufferBytes { get; init; } = 8 * 1024 * 1024;

    /// <summary>Time allowed for the hello exchange on each new transport. Default 10 seconds.</summary>
    public TimeSpan HelloTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Time a graceful close waits for outstanding bytes to be acknowledged. Default 5 seconds.</summary>
    public TimeSpan CloseTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>First delay between initiator reconnect attempts; it doubles up to <see cref="MaxReconnectDelay"/>. Default 100 ms.</summary>
    public TimeSpan InitialReconnectDelay { get; init; } = TimeSpan.FromMilliseconds(100);

    /// <summary>Largest delay between reconnect attempts. Default 5 seconds.</summary>
    public TimeSpan MaxReconnectDelay { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Clock for the recovery window and ticket expiry; tests substitute it.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    internal void Validate()
    {
        if (RecoveryWindow < TimeSpan.FromMilliseconds(100) || RecoveryWindow > TimeSpan.FromMinutes(10))
        {
            throw new ArgumentOutOfRangeException(nameof(RecoveryWindow), "RecoveryWindow must be between 100 ms and 10 minutes.");
        }

        if (MaxUnackedBytes < ResumableSession.MaxRecordData || MaxReceiveBufferBytes < ResumableSession.MaxRecordData)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxUnackedBytes), "Buffers must hold at least one 64 KiB record.");
        }

        if (MaxUnackedBytesPerChannel < 1 || MaxUnackedBytesPerChannel > MaxUnackedBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxUnackedBytesPerChannel), "MaxUnackedBytesPerChannel must be between 1 and MaxUnackedBytes.");
        }

        if (HelloTimeout <= TimeSpan.Zero || CloseTimeout < TimeSpan.Zero || InitialReconnectDelay <= TimeSpan.Zero || MaxReconnectDelay < InitialReconnectDelay)
        {
            throw new ArgumentOutOfRangeException(nameof(HelloTimeout), "Timeouts and delays must be positive.");
        }

        ArgumentNullException.ThrowIfNull(TimeProvider);
    }
}

/// <summary>Opens a replacement secure transport for <see cref="ResumableSession"/> recovery.</summary>
/// <param name="ticket">
/// The latest resumption ticket from the responder, or null if none is usable. Pass it to
/// <see cref="ISecureSessionProvider.ResumeAsync"/>; otherwise perform a full handshake with the same peer. The ticket is
/// single use: the session never passes it twice.
/// </param>
/// <param name="cancellationToken">Cancelled when the recovery window ends or the session closes.</param>
public delegate ValueTask<SecureSession> ResumableReconnect(ResumptionTicket? ticket, CancellationToken cancellationToken);

/// <summary>
/// A logical session that survives transport loss and migration: an ordered, exactly-once byte stream carried over a
/// sequence of <see cref="SecureSession"/> transports, each established with a fresh hybrid key exchange (a full
/// handshake, or a <see cref="ResumptionTicket"/> resumption). Run a <see cref="Multiplexer"/> over it so every channel
/// recovers automatically.
/// </summary>
/// <remarks>
/// <para>Wire format on each transport (version <see cref="FormatVersion"/>, frozen by the owner 2026-12-15; changes need a new version): one byte
/// format, then a hello <c>kind(1) | session id(32) | received offset(uint64 LE)</c> from each side (initiator first;
/// kinds 0 new, 1 resume, 2 accepted, 3 unknown session). Then records: <c>1 data: offset(uint64) | length(uint32) | bytes</c>
/// (at most 64 KiB), <c>2 ack: offset(uint64)</c>, <c>3 ticket: length(uint16) | ticket</c> (responder to initiator),
/// <c>4 close: final offset(uint64)</c>.</para>
/// <para>Bytes are retained until acknowledged and retransmitted from the peer's received offset after reconnection;
/// duplicates are dropped by offset, a gap fails the session. Nothing is re-executed: a request delivered once is never
/// delivered again, and if recovery fails, operations whose responses had not arrived fail with an outcome-unknown error.
/// Only the initiator reconnects; the responder accepts replacement transports through <see cref="ResumableSessionListener"/>.
/// No application data is sent before a transport's handshake completes (no zero-RTT data).</para>
/// </remarks>
public sealed partial class ResumableSession : Stream
{
    /// <summary>The per-transport format byte. It differs from <see cref="Multiplexer.SessionFormatVersion"/> so the two cannot be confused.</summary>
    public const byte FormatVersion = 2;

    internal const int MaxRecordData = 64 * 1024;
    internal const int SessionIdLength = 32;
    internal const int HelloLength = 1 + SessionIdLength + 8;

    private const byte HelloNew = 0;
    private const byte HelloResume = 1;
    private const byte HelloAccepted = 2;
    private const byte HelloUnknown = 3;

    private const byte DataRecord = 1;
    private const byte AckRecord = 2;
    private const byte TicketRecord = 3;
    private const byte CloseRecord = 4;
    private const int MaxTicketRecord = 256;

    private readonly Lock _sync = new();
    private readonly byte[] _id;
    private readonly ResumableSessionOptions _options;
    private readonly ResumableReconnect? _reconnect;
    private readonly ResumptionTicketStore? _tickets;
    private readonly Action<ResumableSession>? _onClosed;
    private readonly ILogger _logger;
    private readonly List<Segment> _unacked = [];
    private readonly Queue<byte[]> _received = new();
    private readonly SemaphoreSlim _attachGate = new(1, 1);
    private readonly CancellationTokenSource _closing = new();
    private TaskCompletionSource _changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Attachment? _attachment;
    private ResumptionTicket? _ticket;
    private ITimer? _recoveryTimer;
    private ResumableSessionState _state;
    private Exception? _failure;
    private long _writeEnd;
    private long _acked;
    private long _receivedEnd;
    private long _bufferedBytes;
    private int _headOffset;
    private long _peerFinal = -1;
    private bool _localClosed;
    private int _recoveries;
    private Task? _reconnectLoop;
    private Task? _disposeTask;

    private ResumableSession(byte[] id, AuthenticatedPeer peer, bool isInitiator, ResumableSessionOptions options, ResumableReconnect? reconnect,
        ResumptionTicketStore? tickets, Action<ResumableSession>? onClosed, ILogger? logger)
    {
        _id = id;
        Peer = peer;
        IsInitiator = isInitiator;
        _options = options;
        _reconnect = reconnect;
        _tickets = tickets;
        _onClosed = onClosed;
        _logger = logger ?? NullLogger.Instance;
    }

    /// <summary>The authenticated peer. Every replacement transport must authenticate the same peer.</summary>
    public AuthenticatedPeer Peer { get; }

    /// <summary>True on the side that created the session and reconnects after transport loss.</summary>
    public bool IsInitiator { get; }

    /// <summary>The bounds in effect.</summary>
    public ResumableSessionOptions Options => _options;

    /// <summary>The 32-byte random logical session id, for diagnostics.</summary>
    public ReadOnlySpan<byte> SessionId => _id;

    /// <summary>The current state.</summary>
    public ResumableSessionState State
    {
        get
        {
            lock (_sync)
            {
                return _state;
            }
        }
    }

    /// <summary>The attached transport, or null while suspended or closed. Use it for diagnostics (suite, resumption), not I/O.</summary>
    public SecureSession? Transport
    {
        get
        {
            lock (_sync)
            {
                return _attachment?.Transport;
            }
        }
    }

    /// <summary>Number of times a replacement transport was attached (recoveries and migrations).</summary>
    public int Recoveries => Volatile.Read(ref _recoveries);

    /// <summary>Bytes written but not yet acknowledged by the peer.</summary>
    public long UnackedBytes
    {
        get
        {
            lock (_sync)
            {
                return _writeEnd - _acked;
            }
        }
    }

    /// <summary>Raised (outside internal locks) when <see cref="State"/> changes or a replacement transport is attached.</summary>
    public event EventHandler<ResumableSessionState>? StateChanged;

    /// <inheritdoc />
    public override bool CanRead => true;

    /// <inheritdoc />
    public override bool CanWrite => true;

    /// <inheritdoc />
    public override bool CanSeek => false;

    /// <inheritdoc />
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc />
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>
    /// Starts a new logical session as initiator over an established transport. After transport loss the session calls
    /// <paramref name="reconnect"/> (with backoff) until a replacement is attached or the recovery window ends.
    /// </summary>
    /// <exception cref="ResumableSessionException">The responder did not complete the hello.</exception>
    public static async Task<ResumableSession> ConnectAsync(SecureSession transport, ResumableReconnect reconnect, ResumableSessionOptions? options = null,
        ILogger<ResumableSession>? logger = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(reconnect);
        if (!transport.IsInitiator)
        {
            throw new ArgumentException("Only the initiator of the secure session starts a resumable session.", nameof(transport));
        }

        options ??= ResumableSessionOptions.Default;
        options.Validate();
        var session = new ResumableSession(RandomNumberGenerator.GetBytes(SessionIdLength), transport.Peer, isInitiator: true, options, reconnect, null, null, logger);
        try
        {
            var reply = await session.HelloAsync(transport, HelloNew, 0, cancellationToken).ConfigureAwait(false);
            if (reply.Kind != HelloAccepted || reply.Offset != 0)
            {
                throw new ResumableSessionException(ResumableSessionError.HandshakeFailed, "The responder did not accept the new session.");
            }

            session.Attach(transport, 0, initial: true);
            return session;
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            session.Close(null);
            throw;
        }
    }

    /// <summary>
    /// Moves the session to another transport now (for example a direct path replacing a relay, or a periodic fresh hybrid
    /// key establishment). The old transport is closed; unacknowledged bytes are retransmitted on the new one. Initiator only.
    /// </summary>
    public async Task MigrateAsync(SecureSession transport, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        if (!IsInitiator)
        {
            throw new InvalidOperationException("Only the initiator migrates a resumable session.");
        }

        await _attachGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await ResumeOnAsync(transport, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _attachGate.Release();
        }
    }

    /// <summary>
    /// Moves the session to a transport opened by <paramref name="connect"/>, which receives the latest resumption ticket
    /// (or null) exactly as a recovery would, so the move uses a fresh resumed handshake when a ticket is available. A
    /// ticket the handshake consumed is gone even if the move fails; one left unused by a failed
    /// <paramref name="connect"/> is kept for later recoveries. The current transport keeps carrying data while the new one
    /// is opened and authenticated, and recovery of a lost transport is not blocked while <paramref name="connect"/> runs;
    /// if it fails the session stays on its transport. Initiator only.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The session is closed.</exception>
    public async Task MigrateAsync(ResumableReconnect connect, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connect);
        if (!IsInitiator)
        {
            throw new InvalidOperationException("Only the initiator migrates a resumable session.");
        }

        var ticket = TakeTicket(throwIfClosed: true);
        SecureSession transport;
        try
        {
            transport = await connect(ticket, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            ReturnTicket(ticket);
            throw;
        }

        ticket?.Dispose();
        try
        {
            await _attachGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        try
        {
            await ResumeOnAsync(transport, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _attachGate.Release();
        }
    }

    // Takes the latest usable ticket (null if none or expired). Under _sync so concurrent movers never share one.
    private ResumptionTicket? TakeTicket(bool throwIfClosed)
    {
        ResumptionTicket? ticket;
        lock (_sync)
        {
            if (throwIfClosed)
            {
                ObjectDisposedException.ThrowIf(_state == ResumableSessionState.Closed, this);
            }

            ticket = _ticket;
            _ticket = null;
        }

        if (ticket is { IsConsumed: false } && ticket.ExpiresAt <= _options.TimeProvider.GetUtcNow())
        {
            ticket.Dispose();
            ticket = null;
        }

        return ticket;
    }

    // Keeps a ticket that a failed dial never presented, unless a newer one arrived or the session closed.
    private void ReturnTicket(ResumptionTicket? ticket)
    {
        if (ticket is null)
        {
            return;
        }

        lock (_sync)
        {
            if (!ticket.IsConsumed && _ticket is null && _state != ResumableSessionState.Closed)
            {
                _ticket = ticket;
                return;
            }
        }

        ticket.Dispose();
    }

    /// <inheritdoc />
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        while (true)
        {
            Task wait;
            lock (_sync)
            {
                if (_received.TryPeek(out var head))
                {
                    var n = Math.Min(buffer.Length, head.Length - _headOffset);
                    head.AsSpan(_headOffset, n).CopyTo(buffer.Span);
                    _headOffset += n;
                    if (_headOffset == head.Length)
                    {
                        _received.Dequeue();
                        _headOffset = 0;
                    }

                    _bufferedBytes -= n;
                    PulseLocked();
                    return n;
                }

                if (_failure is { } failure)
                {
                    throw Wrap(failure);
                }

                if (_peerFinal >= 0 && _receivedEnd == _peerFinal)
                {
                    return 0;
                }

                if (_state == ResumableSessionState.Closed)
                {
                    throw new ObjectDisposedException(nameof(ResumableSession));
                }

                wait = _changed.Task;
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc />
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (!buffer.IsEmpty)
        {
            Task wait;
            lock (_sync)
            {
                if (_failure is { } failure)
                {
                    throw Wrap(failure);
                }

                if (_state == ResumableSessionState.Closed || _localClosed)
                {
                    throw new ObjectDisposedException(nameof(ResumableSession));
                }

                var space = _options.MaxUnackedBytes - (_writeEnd - _acked);
                if (space > 0)
                {
                    var n = (int)Math.Min(Math.Min(space, buffer.Length), MaxRecordData);
                    _unacked.Add(new Segment(_writeEnd, buffer[..n].ToArray()));
                    _writeEnd += n;
                    buffer = buffer[n..];
                    PulseLocked();
                    continue;
                }

                wait = _changed.Task;
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Bytes are handed to the transport writer as they are written; flushing is not needed.</summary>
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc />
    public override void Flush()
    {
    }

    /// <inheritdoc />
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc />
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc />
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc />
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc />
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc />
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>
    /// Closes the logical session gracefully: waits up to <see cref="ResumableSessionOptions.CloseTimeout"/> for written bytes
    /// to be acknowledged, tells the peer, and closes the transport. Tickets for the session are revoked.
    /// </summary>
    public override ValueTask DisposeAsync()
    {
        lock (_sync)
        {
            _disposeTask ??= DisposeCoreAsync();
        }

        GC.SuppressFinalize(this);
        return new ValueTask(_disposeTask);
    }

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        base.Dispose(disposing);
    }

    internal static async Task<Hello> ReadHelloAsync(Stream transport, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        var buffer = new byte[1 + HelloLength];
        try
        {
            await transport.ReadExactlyAsync(buffer, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ResumableSessionException(ResumableSessionError.HandshakeFailed, "The peer did not send a hello in time.");
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            throw new ResumableSessionException(ResumableSessionError.HandshakeFailed, "The transport closed during the hello.", ex);
        }

        if (buffer[0] != FormatVersion)
        {
            throw new ResumableSessionException(ResumableSessionError.ProtocolViolation, $"Unsupported resumable session format {buffer[0]}; expected {FormatVersion}.");
        }

        var offset = BinaryPrimitives.ReadUInt64LittleEndian(buffer.AsSpan(2 + SessionIdLength));
        if (buffer[1] > HelloUnknown || offset > long.MaxValue)
        {
            throw new ResumableSessionException(ResumableSessionError.ProtocolViolation, "Malformed hello.");
        }

        return new Hello(buffer[1], buffer.AsSpan(2, SessionIdLength).ToArray(), (long)offset);
    }

    internal static async Task WriteHelloAsync(Stream transport, byte kind, ReadOnlyMemory<byte> id, long offset, CancellationToken cancellationToken)
    {
        var buffer = new byte[1 + HelloLength];
        buffer[0] = FormatVersion;
        buffer[1] = kind;
        id.Span.CopyTo(buffer.AsSpan(2));
        BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(2 + SessionIdLength), (ulong)offset);
        await transport.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        await transport.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    internal static Task RejectAsync(Stream transport, ReadOnlyMemory<byte> id, CancellationToken cancellationToken) =>
        WriteHelloAsync(transport, HelloUnknown, id, 0, cancellationToken);

    // Responder: a new logical session announced by the initiator's hello.
    internal static async Task<ResumableSession> AcceptNewAsync(SecureSession transport, byte[] id, ResumableSessionOptions options, ResumptionTicketStore? tickets,
        Action<ResumableSession> onClosed, ILogger? logger, CancellationToken cancellationToken)
    {
        var session = new ResumableSession(id, transport.Peer, isInitiator: false, options, null, tickets, onClosed, logger);
        await WriteHelloAsync(transport, HelloAccepted, id, 0, cancellationToken).ConfigureAwait(false);
        session.Attach(transport, 0, initial: true);
        return session;
    }

    // Responder: a replacement transport for this session. Newest wins: an older attachment is detached.
    internal async Task AcceptResumeAsync(SecureSession transport, long peerReceived, CancellationToken cancellationToken)
    {
        if (!transport.Peer.PeerId.Equals(Peer.PeerId))
        {
            throw new ResumableSessionException(ResumableSessionError.PeerMismatch, "The replacement transport authenticated a different peer.");
        }

        long received;
        Attachment? old;
        lock (_sync)
        {
            if (_state == ResumableSessionState.Closed)
            {
                throw new ResumableSessionException(ResumableSessionError.SessionUnknown, "The session is closed.");
            }

            ValidatePeerReceivedLocked(peerReceived);
            old = DetachLocked();
            received = _receivedEnd;
        }

        old?.Stop();
        try
        {
            await WriteHelloAsync(transport, HelloAccepted, _id, received, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // The new transport failed during the hello; the session stays suspended until another one arrives.
            BeginSuspension();
            throw new ResumableSessionException(ResumableSessionError.HandshakeFailed, "The replacement transport failed during the hello.", ex);
        }

        Attach(transport, peerReceived, initial: false);
    }

    internal bool MatchesId(ReadOnlySpan<byte> id) => CryptographicOperations.FixedTimeEquals(id, _id);

    private async Task<Hello> HelloAsync(SecureSession transport, byte kind, long received, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(_options.HelloTimeout);
        try
        {
            await WriteHelloAsync(transport, kind, _id, received, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            throw new ResumableSessionException(ResumableSessionError.HandshakeFailed, "The transport failed during the hello.", ex);
        }

        var reply = await ReadHelloAsync(transport, _options.HelloTimeout, cancellationToken).ConfigureAwait(false);
        if (!MatchesId(reply.Id))
        {
            throw new ResumableSessionException(ResumableSessionError.ProtocolViolation, "The responder answered for another session.");
        }

        if (reply.Kind == HelloUnknown)
        {
            throw new ResumableSessionException(ResumableSessionError.SessionUnknown, "The responder no longer knows this session.");
        }

        return reply;
    }

    private async Task ResumeOnAsync(SecureSession transport, CancellationToken cancellationToken)
    {
        try
        {
            if (!transport.Peer.PeerId.Equals(Peer.PeerId))
            {
                throw new ResumableSessionException(ResumableSessionError.PeerMismatch, "The replacement transport authenticated a different peer.");
            }

            long received;
            Attachment? old;
            lock (_sync)
            {
                if (_state == ResumableSessionState.Closed)
                {
                    throw _failure is { } f ? Wrap(f) : new ObjectDisposedException(nameof(ResumableSession));
                }

                old = DetachLocked();
                received = _receivedEnd;
            }

            old?.Stop();
            var reply = await HelloAsync(transport, HelloResume, received, cancellationToken).ConfigureAwait(false);
            if (reply.Kind != HelloAccepted)
            {
                throw new ResumableSessionException(ResumableSessionError.ProtocolViolation, "Unexpected hello reply.");
            }

            lock (_sync)
            {
                ValidatePeerReceivedLocked(reply.Offset);
            }

            Attach(transport, reply.Offset, initial: false);
        }
        catch (ResumableSessionException ex) when (ex.Error is ResumableSessionError.SessionUnknown or ResumableSessionError.ProtocolViolation)
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            FailSession(ex);
            throw;
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            BeginSuspension();
            throw;
        }
    }

    private void ValidatePeerReceivedLocked(long peerReceived)
    {
        if (peerReceived < _acked || peerReceived > _writeEnd)
        {
            throw new ResumableSessionException(ResumableSessionError.ProtocolViolation,
                $"The peer reports {peerReceived} bytes received, outside the retained range [{_acked}, {_writeEnd}].");
        }
    }

    private void Attach(SecureSession transport, long peerReceived, bool initial)
    {
        var attachment = new Attachment(transport, peerReceived);
        byte[]? ticket = null;
        if (!IsInitiator && _tickets is { } store)
        {
            store.Revoke(_id);
            ticket = store.Issue(transport, _id);
        }

        bool closed;
        Attachment? replaced = null;
        lock (_sync)
        {
            closed = _state == ResumableSessionState.Closed;
            if (!closed)
            {
                replaced = DetachLocked();
                TrimLocked(peerReceived);

                // With concurrent replacement transports the peer may have acknowledged more than its hello reported.
                attachment.Sent = Math.Max(peerReceived, _acked);
                attachment.PendingTicket = ticket;
                attachment.AckSent = initial ? 0 : -1;
                _attachment = attachment;
                _state = ResumableSessionState.Connected;
                _recoveryTimer?.Dispose();
                _recoveryTimer = null;
                PulseLocked();
            }
        }

        replaced?.Stop();
        if (closed)
        {
            _ = transport.DisposeAsync().AsTask();
            return;
        }

        if (!initial)
        {
            Interlocked.Increment(ref _recoveries);
            LogRecovered(_logger, IsInitiator, transport.IsResumed);
        }

        attachment.WriteLoop = Task.Run(() => WriteLoopAsync(attachment));
        attachment.ReadLoop = Task.Run(() => ReadLoopAsync(attachment));
        RaiseStateChanged(ResumableSessionState.Connected);
    }

    private Attachment? DetachLocked()
    {
        var old = _attachment;
        _attachment = null;
        if (old is not null)
        {
            old.Stale = true;
        }

        return old;
    }

    private void TrimLocked(long acked)
    {
        if (acked <= _acked)
        {
            return;
        }

        _acked = acked;
        var remove = 0;
        while (remove < _unacked.Count && _unacked[remove].Offset + _unacked[remove].Data.Length <= acked)
        {
            remove++;
        }

        _unacked.RemoveRange(0, remove);
        PulseLocked();
    }

    private async Task WriteLoopAsync(Attachment a)
    {
        var record = new byte[1 + 8 + 4 + MaxRecordData];
        var dirty = false;
        try
        {
            while (true)
            {
                Task? wait = null;
                var length = 0;
                lock (_sync)
                {
                    if (a.Stale)
                    {
                        return;
                    }

                    if (a.PendingTicket is { } ticket)
                    {
                        record[0] = TicketRecord;
                        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(1), (ushort)ticket.Length);
                        ticket.CopyTo(record, 3);
                        length = 3 + ticket.Length;
                        a.PendingTicket = null;
                    }
                    else if (_receivedEnd > a.AckSent && _receivedEnd > 0)
                    {
                        record[0] = AckRecord;
                        BinaryPrimitives.WriteUInt64LittleEndian(record.AsSpan(1), (ulong)_receivedEnd);
                        length = 9;
                        a.AckSent = _receivedEnd;
                    }
                    else if (a.Sent < _writeEnd)
                    {
                        length = FillDataLocked(a, record);
                    }
                    else if (_localClosed && !a.CloseSent)
                    {
                        record[0] = CloseRecord;
                        BinaryPrimitives.WriteUInt64LittleEndian(record.AsSpan(1), (ulong)_writeEnd);
                        length = 9;
                        a.CloseSent = true;
                    }
                    else if (!dirty)
                    {
                        wait = _changed.Task;
                    }
                }

                if (length > 0)
                {
                    await a.Transport.WriteAsync(record.AsMemory(0, length), a.Token).ConfigureAwait(false);
                    dirty = true;
                }
                else if (wait is null)
                {
                    await a.Transport.FlushAsync(a.Token).ConfigureAwait(false);
                    dirty = false;
                }
                else
                {
                    await wait.WaitAsync(a.Token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (a.Token.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or NotSupportedException or SecureSessionException)
        {
            TransportLost(a, ex);
        }
    }

    private int FillDataLocked(Attachment a, byte[] record)
    {
        var index = 0;
        while (_unacked[index].Offset + _unacked[index].Data.Length <= a.Sent)
        {
            index++;
        }

        var filled = 0;
        var start = a.Sent;
        while (index < _unacked.Count && filled < MaxRecordData)
        {
            var segment = _unacked[index];
            var skip = (int)(start + filled - segment.Offset);
            var n = Math.Min(segment.Data.Length - skip, MaxRecordData - filled);
            segment.Data.AsSpan(skip, n).CopyTo(record.AsSpan(13 + filled));
            filled += n;
            if (skip + n == segment.Data.Length)
            {
                index++;
            }
        }

        record[0] = DataRecord;
        BinaryPrimitives.WriteUInt64LittleEndian(record.AsSpan(1), (ulong)start);
        BinaryPrimitives.WriteUInt32LittleEndian(record.AsSpan(9), (uint)filled);
        a.Sent = start + filled;
        return 13 + filled;
    }

    private async Task ReadLoopAsync(Attachment a)
    {
        var header = new byte[13];
        var transport = a.Transport;
        try
        {
            while (true)
            {
                if (await transport.ReadAsync(header.AsMemory(0, 1), a.Token).ConfigureAwait(false) == 0)
                {
                    TransportLost(a, null);
                    return;
                }

                switch (header[0])
                {
                    case DataRecord:
                    {
                        await transport.ReadExactlyAsync(header.AsMemory(1, 12), a.Token).ConfigureAwait(false);
                        var offset = BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(1));
                        var length = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(9));
                        if (length == 0 || length > MaxRecordData || offset > long.MaxValue - MaxRecordData)
                        {
                            throw Violation("Malformed data record.");
                        }

                        var data = new byte[length];
                        await transport.ReadExactlyAsync(data, a.Token).ConfigureAwait(false);
                        if (!await DeliverAsync(a, (long)offset, data).ConfigureAwait(false))
                        {
                            return;
                        }

                        break;
                    }

                    case AckRecord:
                    {
                        await transport.ReadExactlyAsync(header.AsMemory(1, 8), a.Token).ConfigureAwait(false);
                        var offset = BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(1));
                        lock (_sync)
                        {
                            if (a.Stale)
                            {
                                return;
                            }

                            if (offset > (ulong)a.Sent)
                            {
                                throw Violation("The peer acknowledged bytes that were not sent.");
                            }

                            TrimLocked((long)offset);
                        }

                        break;
                    }

                    case TicketRecord:
                    {
                        await transport.ReadExactlyAsync(header.AsMemory(1, 2), a.Token).ConfigureAwait(false);
                        var length = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(1));
                        if (!IsInitiator || length == 0 || length > MaxTicketRecord)
                        {
                            throw Violation("Unexpected ticket record.");
                        }

                        var encoded = new byte[length];
                        await transport.ReadExactlyAsync(encoded, a.Token).ConfigureAwait(false);
                        ResumptionTicket ticket;
                        try
                        {
                            ticket = ResumptionTicket.Decode(encoded, transport, _options.TimeProvider);
                        }
                        catch (ArgumentException ex)
                        {
                            throw Violation("Malformed resumption ticket.", ex);
                        }

                        ResumptionTicket? previous;
                        lock (_sync)
                        {
                            previous = _ticket;
                            _ticket = ticket;
                        }

                        previous?.Dispose();
                        break;
                    }

                    case CloseRecord:
                    {
                        await transport.ReadExactlyAsync(header.AsMemory(1, 8), a.Token).ConfigureAwait(false);
                        var final = BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(1));
                        lock (_sync)
                        {
                            if (a.Stale)
                            {
                                return;
                            }

                            if (final != (ulong)_receivedEnd)
                            {
                                throw Violation("The peer closed at an offset that does not match the bytes received.");
                            }

                            _peerFinal = (long)final;
                            PulseLocked();
                        }

                        break;
                    }

                    default:
                        throw Violation($"Unknown record type {header[0]}.");
                }
            }
        }
        catch (OperationCanceledException) when (a.Token.IsCancellationRequested)
        {
        }
        catch (ResumableSessionException ex)
        {
            LogViolation(_logger, ex.Message);
            FailSession(ex);
        }
        catch (Exception ex) when (ex is IOException or EndOfStreamException or ObjectDisposedException or NotSupportedException or SecureSessionException)
        {
            TransportLost(a, ex);
        }
    }

    // Appends new bytes, dropping any prefix already received; waits while the receive buffer is full.
    private async Task<bool> DeliverAsync(Attachment a, long offset, byte[] data)
    {
        while (true)
        {
            Task wait;
            lock (_sync)
            {
                if (a.Stale)
                {
                    return false;
                }

                if (offset > _receivedEnd)
                {
                    throw Violation($"Gap in received bytes: expected offset {_receivedEnd}, got {offset}.");
                }

                if (_peerFinal >= 0)
                {
                    throw Violation("Data after close.");
                }

                var skip = _receivedEnd - offset;
                if (skip >= data.Length)
                {
                    return true;
                }

                if (_bufferedBytes < _options.MaxReceiveBufferBytes)
                {
                    var fresh = skip == 0 ? data : data.AsSpan((int)skip).ToArray();
                    _received.Enqueue(fresh);
                    _bufferedBytes += fresh.Length;
                    _receivedEnd += fresh.Length;
                    PulseLocked();
                    return true;
                }

                wait = _changed.Task;
            }

            await wait.WaitAsync(a.Token).ConfigureAwait(false);
        }
    }

    private void TransportLost(Attachment a, Exception? error)
    {
        lock (_sync)
        {
            if (a.Stale || _state == ResumableSessionState.Closed)
            {
                return;
            }

            if (_peerFinal < 0)
            {
                DetachLocked();
            }
        }

        if (_peerFinal >= 0)
        {
            // The peer ended the logical session; there is nothing to recover. Buffered bytes remain readable.
            Close(null);
            return;
        }

        a.Stop();
        LogTransportLost(_logger, IsInitiator, error?.GetType().Name ?? "end of stream");
        BeginSuspension();
    }

    private void BeginSuspension()
    {
        var raise = false;
        lock (_sync)
        {
            if (_state == ResumableSessionState.Closed || _attachment is not null)
            {
                return;
            }

            if (_state != ResumableSessionState.Suspended)
            {
                _state = ResumableSessionState.Suspended;
                raise = true;
            }

            _recoveryTimer ??= _options.TimeProvider.CreateTimer(static s => ((ResumableSession)s!).RecoveryExpired(), this, _options.RecoveryWindow, Timeout.InfiniteTimeSpan);
            if (IsInitiator && (_reconnectLoop is null || _reconnectLoop.IsCompleted))
            {
                _reconnectLoop = Task.Run(ReconnectLoopAsync);
            }

            PulseLocked();
        }

        if (raise)
        {
            RaiseStateChanged(ResumableSessionState.Suspended);
        }
    }

    private void RecoveryExpired()
    {
        lock (_sync)
        {
            if (_state != ResumableSessionState.Suspended)
            {
                return;
            }
        }

        FailSession(new ResumableSessionException(ResumableSessionError.RecoveryWindowExpired,
            $"No transport was re-established within the {_options.RecoveryWindow.TotalSeconds:0.#} s recovery window; operations without a response have an unknown outcome."));
    }

    private async Task ReconnectLoopAsync()
    {
        var delay = _options.InitialReconnectDelay;
        var token = _closing.Token;
        while (!token.IsCancellationRequested)
        {
            lock (_sync)
            {
                if (_state != ResumableSessionState.Suspended)
                {
                    return;
                }
            }

            await _attachGate.WaitAsync(token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (token.IsCancellationRequested)
            {
                return;
            }

            try
            {
                lock (_sync)
                {
                    if (_state != ResumableSessionState.Suspended)
                    {
                        return;
                    }
                }

                var ticket = TakeTicket(throwIfClosed: false);
                SecureSession transport;
                try
                {
                    transport = await _reconnect!(ticket, token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !token.IsCancellationRequested)
                {
                    ReturnTicket(ticket);
                    LogReconnectFailed(_logger, ex.GetType().Name);
                    goto Retry;
                }
                catch
                {
                    ticket?.Dispose();
                    throw;
                }

                ticket?.Dispose();

                try
                {
                    await ResumeOnAsync(transport, token).ConfigureAwait(false);
                    return;
                }
                catch (ResumableSessionException ex) when (ex.Error is ResumableSessionError.SessionUnknown or ResumableSessionError.ProtocolViolation)
                {
                    return;
                }
                catch (Exception ex) when (ex is ResumableSessionException or IOException or ObjectDisposedException || (ex is OperationCanceledException && !token.IsCancellationRequested))
                {
                    LogReconnectFailed(_logger, ex.GetType().Name);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            finally
            {
                _attachGate.Release();
            }

        Retry:
            try
            {
                await Task.Delay(delay, _options.TimeProvider, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, _options.MaxReconnectDelay.Ticks));
        }
    }

    private void FailSession(Exception error)
    {
        if (Close(error))
        {
            LogFailed(_logger, IsInitiator, error.Message);
        }
    }

    // Marks the session closed and releases resources. Returns false if it was already closed.
    private bool Close(Exception? error)
    {
        Attachment? attachment;
        ResumptionTicket? ticket;
        lock (_sync)
        {
            if (_state == ResumableSessionState.Closed)
            {
                return false;
            }

            _state = ResumableSessionState.Closed;
            _failure ??= error;
            attachment = DetachLocked();
            ticket = _ticket;
            _ticket = null;
            _recoveryTimer?.Dispose();
            _recoveryTimer = null;
            _unacked.Clear();
            PulseLocked();
        }

        _closing.Cancel();
        attachment?.Stop();
        ticket?.Dispose();
        _tickets?.Revoke(_id);
        _onClosed?.Invoke(this);
        RaiseStateChanged(ResumableSessionState.Closed);
        return true;
    }

    private async Task DisposeCoreAsync()
    {
        Task? wait = null;
        lock (_sync)
        {
            if (_state != ResumableSessionState.Closed)
            {
                _localClosed = true;
                PulseLocked();
            }
        }

        using (var timeout = new CancellationTokenSource(_options.CloseTimeout, _options.TimeProvider))
        {
            while (!timeout.IsCancellationRequested)
            {
                lock (_sync)
                {
                    if (_state == ResumableSessionState.Closed || _attachment is null ||
                        (_acked == _writeEnd && _attachment is { CloseSent: true }))
                    {
                        break;
                    }

                    wait = _changed.Task;
                }

                await wait.WaitAsync(timeout.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }

        Attachment? attachment;
        lock (_sync)
        {
            attachment = _attachment;
        }

        if (attachment is not null)
        {
            try
            {
                await attachment.Transport.FlushAsync(CancellationToken.None).WaitAsync(_options.CloseTimeout).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or TimeoutException or NotSupportedException)
            {
            }
        }

        Close(null);
        if (attachment is not null)
        {
            await Task.WhenAll(attachment.ReadLoop, attachment.WriteLoop).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        if (_reconnectLoop is { } loop)
        {
            await loop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        _closing.Dispose();
        _attachGate.Dispose();
    }

    private void PulseLocked()
    {
        var changed = _changed;
        _changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        changed.TrySetResult();
    }

    private void RaiseStateChanged(ResumableSessionState state)
    {
        try
        {
            StateChanged?.Invoke(this, state);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogHandlerFailed(_logger, ex.GetType().Name);
        }
    }

    private static ResumableSessionException Violation(string message, Exception? inner = null) =>
        new(ResumableSessionError.ProtocolViolation, message, inner);

    private static Exception Wrap(Exception failure) => failure is ResumableSessionException rse
        ? new ResumableSessionException(rse.Error, rse.Message, rse)
        : new IOException("The resumable session failed.", failure);

    [LoggerMessage(EventId = 7001, Level = LogLevel.Information, Message = "Resumable session transport lost (initiator: {IsInitiator}, cause: {Cause}); suspending")]
    private static partial void LogTransportLost(ILogger logger, bool isInitiator, string cause);

    [LoggerMessage(EventId = 7002, Level = LogLevel.Information, Message = "Resumable session recovered on a new transport (initiator: {IsInitiator}, resumed handshake: {Resumed})")]
    private static partial void LogRecovered(ILogger logger, bool isInitiator, bool resumed);

    [LoggerMessage(EventId = 7003, Level = LogLevel.Debug, Message = "Resumable session reconnect attempt failed: {Error}")]
    private static partial void LogReconnectFailed(ILogger logger, string error);

    [LoggerMessage(EventId = 7004, Level = LogLevel.Warning, Message = "Resumable session failed (initiator: {IsInitiator}): {Reason}")]
    private static partial void LogFailed(ILogger logger, bool isInitiator, string reason);

    [LoggerMessage(EventId = 7005, Level = LogLevel.Warning, Message = "Resumable session peer violated the protocol: {Reason}")]
    private static partial void LogViolation(ILogger logger, string reason);

    [LoggerMessage(EventId = 7006, Level = LogLevel.Warning, Message = "A StateChanged handler threw {Error}")]
    private static partial void LogHandlerFailed(ILogger logger, string error);

    internal readonly record struct Hello(byte Kind, byte[] Id, long Offset);

    private readonly record struct Segment(long Offset, byte[] Data);

    private sealed class Attachment(SecureSession transport, long sent)
    {
        private readonly CancellationTokenSource _stop = new();

        public SecureSession Transport { get; } = transport;

        public CancellationToken Token => _stop.Token;

        public long Sent { get; set; } = sent;

        public long AckSent { get; set; }

        public bool CloseSent { get; set; }

        public bool Stale { get; set; }

        public byte[]? PendingTicket { get; set; }

        public Task ReadLoop { get; set; } = Task.CompletedTask;

        public Task WriteLoop { get; set; } = Task.CompletedTask;

        public void Stop()
        {
            try
            {
                _stop.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            _ = Transport.DisposeAsync().AsTask();
        }
    }
}
