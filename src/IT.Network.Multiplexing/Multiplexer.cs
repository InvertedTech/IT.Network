using System.Threading.Channels;
using IT.Network.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Multiplexing;

/// <summary>
/// Protomux-compatible channel multiplexing (wire format of the JS <c>protomux</c> 3.13.1 package) over an authenticated
/// <see cref="SecureSession"/>. Each side first sends a one-byte session format version
/// (<see cref="SessionFormatVersion"/>); then each Protomux message is carried as one frame with a 3-byte little-endian
/// length prefix, the same framing as Hyperswarm secret-stream. High-level channels only run inside mandatory PQC secure sessions: a
/// multiplexer cannot be created over a raw transport stream, so unmodified legacy peers are never admitted.
/// </summary>
/// <remarks>
/// Call <see cref="Start"/> after registering listeners. The read loop reads the session continuously, so a session the
/// peer closes or rejects (for example after a failed trust decision) completes the multiplexer promptly. A malformed
/// frame or exceeded bound fails the whole multiplexer and closes the session, as Protomux does; the exception is a plain
/// channel whose receive buffer overflows, which is closed on its own (<see cref="ChannelCloseReason.ReceiveBufferOverflow"/>).
/// </remarks>
public sealed partial class Multiplexer : IAsyncDisposable
{
    /// <summary>
    /// The session format version each side sends before its first frame. A peer sending another value fails the
    /// multiplexer with <see cref="MultiplexerError.ProtocolViolation"/>.
    /// </summary>
    public const byte SessionFormatVersion = 1;

    private const int ReadBufferSize = 64 * 1024;
    private const int CoalesceBufferSize = 16 * 1024;

    private readonly Stream _stream;
    private readonly bool _ownsStream;
    private readonly bool _sessionPreamble;
    private readonly ILogger _logger;
    private readonly Lock _sync = new();
    private readonly List<MuxChannel?> _local = [];
    private readonly Stack<int> _free = new();
    private readonly List<MuxChannel?> _remote = [];
    private readonly Dictionary<string, ProtocolInfo> _infos = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ChannelListener> _listeners = new(StringComparer.Ordinal);
    private readonly Channel<OutgoingFrame> _sendQueue = Channel.CreateUnbounded<OutgoingFrame>(new() { SingleReader = true });
    private readonly SemaphoreSlim _sendSlots;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _pendingIncoming;
    private int _queuedControl;
    private int _started;
    private bool _closed;
    private Exception? _failure;
    private Task _readLoop = Task.CompletedTask;
    private Task _writeLoop = Task.CompletedTask;
    private Task? _teardown;
    private bool _controlOverflow;

    /// <summary>Creates a multiplexer over an established secure session. It owns the session and disposes it.</summary>
    public Multiplexer(SecureSession session, MultiplexerOptions? options = null, ILogger<Multiplexer>? logger = null)
        : this((Stream)session, options, logger, ownsStream: true, sessionPreamble: true)
    {
        Session = session;
    }

    /// <summary>
    /// Raw-stream constructor for interoperability tests against the JS Protomux oracle only. It is internal so a
    /// production multiplexer can never run over an unauthenticated legacy transport. Without
    /// <paramref name="sessionPreamble"/> the bytes are identical to Protomux.
    /// </summary>
    internal Multiplexer(Stream stream, MultiplexerOptions? options, ILogger? logger, bool ownsStream, bool sessionPreamble = false)
    {
        ArgumentNullException.ThrowIfNull(stream);
        Options = options ?? MultiplexerOptions.Default;
        Options.Validate();
        _stream = stream;
        _ownsStream = ownsStream;
        _sessionPreamble = sessionPreamble;
        _logger = logger ?? NullLogger.Instance;
        _sendSlots = new SemaphoreSlim(Options.MaxQueuedSendFrames, Options.MaxQueuedSendFrames);
    }

    /// <summary>
    /// Creates a multiplexer over a logical session that survives transport loss and migration: channels, streams and RPC
    /// continue across transports without replay. It owns the session and disposes it.
    /// </summary>
    public Multiplexer(ResumableSession session, MultiplexerOptions? options = null, ILogger<Multiplexer>? logger = null)
        : this((Stream)session, options, logger, ownsStream: true, sessionPreamble: true)
    {
        Resumable = session;
    }

    /// <summary>The secure session, or null for a resumable session or the internal raw test constructor.</summary>
    public SecureSession? Session { get; }

    /// <summary>The resumable logical session, if the multiplexer was created over one.</summary>
    public ResumableSession? Resumable { get; }

    /// <summary>The configured bounds.</summary>
    public MultiplexerOptions Options { get; }

    /// <summary>
    /// Completes when the multiplexer closes: successfully when disposed or when the peer ends the session cleanly, or with
    /// a <see cref="MultiplexerException"/> on a protocol violation, limit or session failure.
    /// </summary>
    public Task Completion => _completion.Task;

    /// <summary>Number of channels open or opening on this side.</summary>
    public int ChannelCount
    {
        get
        {
            lock (_sync)
            {
                return _local.Count - _free.Count;
            }
        }
    }

    /// <summary>Starts reading and writing the session. Register listeners first so early open requests are not rejected.</summary>
    public void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) != 0)
        {
            throw new InvalidOperationException("The multiplexer is already started.");
        }

        _writeLoop = Task.Run(WriteLoopAsync);
        _readLoop = Task.Run(ReadLoopAsync);
    }

    /// <summary>Receives open requests for <paramref name="protocol"/>. Without a listener, peer opens are rejected (as in Protomux).</summary>
    /// <exception cref="InvalidOperationException">A listener for the protocol already exists.</exception>
    public ChannelListener Listen(string protocol)
    {
        ValidateProtocol(protocol);
        lock (_sync)
        {
            ThrowIfClosedLocked();
            if (_listeners.ContainsKey(protocol))
            {
                throw new InvalidOperationException($"A listener for '{protocol}' already exists.");
            }

            var listener = new ChannelListener(this, protocol);
            _listeners.Add(protocol, listener);
            return listener;
        }
    }

    /// <summary>
    /// Opens a channel and waits until the peer opens the same protocol and identifier (Protomux pairing). If the peer
    /// already sent a matching open that is not yet accepted, the channel pairs with it immediately.
    /// </summary>
    /// <exception cref="MultiplexerException">The peer rejected the channel, a limit was exceeded, or the multiplexer closed.</exception>
    public Task<MuxChannel> OpenChannelAsync(string protocol, ReadOnlyMemory<byte> id = default, ReadOnlyMemory<byte> handshake = default, CancellationToken cancellationToken = default) =>
        OpenChannelAsync(protocol, id, handshake, waitWhenFull: false, cancellationToken);

    internal async Task<MuxChannel> OpenChannelAsync(string protocol, ReadOnlyMemory<byte> id, ReadOnlyMemory<byte> handshake, bool waitWhenFull, CancellationToken cancellationToken)
    {
        ValidateProtocol(protocol);
        if (id.Length > Options.MaxChannelIdBytes || handshake.Length > Options.MaxHandshakeBytes)
        {
            throw new MultiplexerException(MultiplexerError.LimitExceeded, "The channel identifier or handshake exceeds the configured limit.");
        }

        await _sendSlots.WaitAsync(cancellationToken).ConfigureAwait(false);
        MuxChannel channel;
        try
        {
            lock (_sync)
            {
                ThrowIfClosedLocked();
                var idBytes = id.IsEmpty ? null : id.ToArray();
                var info = GetInfo(protocol, idBytes);
                if (info.Incoming.Count > 0)
                {
                    // Pair with the peer's pending open, as Protomux createChannel does.
                    var remoteId = info.Incoming.First!.Value;
                    channel = _remote[remoteId - 1]!;
                    channel.WaitWhenFull = waitWhenFull;
                    AcceptLocked(channel, handshake, slot: true);
                    return channel;
                }

                channel = new MuxChannel(this, protocol, idBytes, ChannelState.Opening) { LocalHandshake = handshake.ToArray(), WaitWhenFull = waitWhenFull };
                byte[] frame;
                try
                {
                    AllocateLocalIdLocked(channel);
                    frame = EncodeOpen(channel);
                }
                catch
                {
                    if (channel.LocalId != 0)
                    {
                        ReleaseLocalIdLocked(channel.LocalId);
                    }

                    CollectInfo(info);
                    throw;
                }

                info.Outgoing.AddLast(channel.LocalId);
                Enqueue(frame, slot: true);
            }
        }
        catch
        {
            _sendSlots.Release();
            throw;
        }

        try
        {
            await channel.Opened.WaitAsync(cancellationToken).ConfigureAwait(false);
            return channel;
        }
        catch (OperationCanceledException)
        {
            CloseChannel(channel);
            throw;
        }
    }

    /// <summary>Closes every channel and the session. Queued frames are sent for up to <see cref="MultiplexerOptions.CloseTimeout"/>.</summary>
    public ValueTask DisposeAsync()
    {
        Shutdown(ChannelCloseReason.MultiplexerClosed, null);
        return new ValueTask(Teardown(graceful: true));
    }
    internal async ValueTask SendMessageAsync(MuxChannel channel, uint type, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        var localId = channel.LocalId;
        if (localId == 0 || channel.State is not (ChannelState.Opening or ChannelState.Open))
        {
            throw new MultiplexerException(MultiplexerError.ChannelClosed, "The channel is not open.");
        }

        var length = CompactEncoding.UintLength((ulong)localId) + CompactEncoding.UintLength(type) + payload.Length;
        if (length > Options.MaxFrameBytes)
        {
            throw new MultiplexerException(MultiplexerError.LimitExceeded, $"The message exceeds the {Options.MaxFrameBytes}-byte frame limit.");
        }

        var frame = new byte[3 + length];
        WriteHeader(frame, length);
        var offset = 3 + CompactEncoding.WriteUint(frame.AsSpan(3), (ulong)localId);
        offset += CompactEncoding.WriteUint(frame.AsSpan(offset), type);
        payload.Span.CopyTo(frame.AsSpan(offset));

        await _sendSlots.WaitAsync(cancellationToken).ConfigureAwait(false);
        lock (_sync)
        {
            if (_closed || channel.State is not (ChannelState.Opening or ChannelState.Open))
            {
                _sendSlots.Release();
                throw _closed
                    ? new MultiplexerException(MultiplexerError.MultiplexerClosed, "The multiplexer is closed.", _failure)
                    : new MultiplexerException(MultiplexerError.ChannelClosed, "The channel is closed.");
            }

            Enqueue(frame, slot: true);
        }
    }

    internal MuxChannel Accept(MuxChannel channel, ReadOnlyMemory<byte> handshake, bool waitWhenFull)
    {
        if (handshake.Length > Options.MaxHandshakeBytes)
        {
            throw new MultiplexerException(MultiplexerError.LimitExceeded, "The handshake exceeds the configured limit.");
        }

        lock (_sync)
        {
            ThrowIfClosedLocked();
            if (channel.State != ChannelState.Pending)
            {
                throw new MultiplexerException(MultiplexerError.ChannelClosed, "The request was already answered or closed by the peer.");
            }

            channel.WaitWhenFull = waitWhenFull;
            AcceptLocked(channel, handshake, slot: false);
        }

        FailIfControlOverflowed();
        return channel;
    }

    internal void CloseChannel(MuxChannel channel)
    {
        ChannelCloseReason reason;
        lock (_sync)
        {
            // Shutdown already detached every channel and closes them outside the lock; the identifier tables are gone.
            if (_closed)
            {
                return;
            }

            switch (channel.State)
            {
                case ChannelState.Open:
                    TryEnqueueControlLocked(EncodeControl(3, (ulong)channel.LocalId));
                    _remote[channel.RemoteId - 1] = null;
                    ReleaseLocalIdLocked(channel.LocalId);
                    reason = ChannelCloseReason.Local;
                    break;
                case ChannelState.Opening:
                    // The identifier stays reserved in the outgoing queue until the peer's open or reject arrives.
                    TryEnqueueControlLocked(EncodeControl(3, (ulong)channel.LocalId));
                    _local[channel.LocalId - 1] = null;
                    reason = ChannelCloseReason.Local;
                    break;
                case ChannelState.Pending:
                    RemovePendingLocked(channel);
                    TryEnqueueControlLocked(EncodeControl(2, (ulong)channel.RemoteId));
                    reason = ChannelCloseReason.Rejected;
                    break;
                default:
                    return;
            }

            channel.State = ChannelState.Closed;
        }

        channel.MarkClosed(reason, null);
        FailIfControlOverflowed();
    }

    internal void RemoveListener(ChannelListener listener)
    {
        lock (_sync)
        {
            if (!_listeners.TryGetValue(listener.Protocol, out var current) || current != listener)
            {
                return;
            }

            _listeners.Remove(listener.Protocol);
        }

        listener.Complete();
    }

    private static void ValidateProtocol(string protocol)
    {
        ArgumentException.ThrowIfNullOrEmpty(protocol);
    }

    private static string Key(string protocol, byte[]? id) => protocol + "##" + (id is null ? string.Empty : Convert.ToHexStringLower(id));

    private static void WriteHeader(byte[] frame, int length)
    {
        frame[0] = (byte)length;
        frame[1] = (byte)(length >> 8);
        frame[2] = (byte)(length >> 16);
    }

    private static byte[] EncodeControl(byte type, ulong id)
    {
        var length = 2 + CompactEncoding.UintLength(id);
        var frame = new byte[3 + length];
        WriteHeader(frame, length);
        frame[3] = 0;
        frame[4] = type;
        CompactEncoding.WriteUint(frame.AsSpan(5), id);
        return frame;
    }

    private byte[] EncodeOpen(MuxChannel channel)
    {
        var id = channel.IdBytes ?? [];
        var handshake = channel.LocalHandshake.Span;
        int protocolBytes;
        try
        {
            protocolBytes = CompactEncoding.StringLength(channel.Protocol);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("The protocol name is not valid UTF-16.", nameof(channel), ex);
        }

        var length = 2 + CompactEncoding.UintLength((ulong)channel.LocalId) + protocolBytes + CompactEncoding.BufferLength(id) + handshake.Length;
        if (length > Options.MaxFrameBytes)
        {
            throw new MultiplexerException(MultiplexerError.LimitExceeded, "The open message exceeds the frame limit.");
        }

        var frame = new byte[3 + length];
        WriteHeader(frame, length);
        var span = frame.AsSpan(3);
        span[0] = 0;
        span[1] = 1;
        var offset = 2 + CompactEncoding.WriteUint(span[2..], (ulong)channel.LocalId);
        offset += CompactEncoding.WriteString(span[offset..], channel.Protocol);
        offset += CompactEncoding.WriteBuffer(span[offset..], id);
        handshake.CopyTo(span[offset..]);
        return frame;
    }

    private ProtocolInfo GetInfo(string protocol, byte[]? id)
    {
        var key = Key(protocol, id);
        if (!_infos.TryGetValue(key, out var info))
        {
            info = new ProtocolInfo(key);
            _infos.Add(key, info);
        }

        return info;
    }

    private void CollectInfo(ProtocolInfo info)
    {
        if (info.Outgoing.Count == 0 && info.Incoming.Count == 0)
        {
            _infos.Remove(info.Key);
        }
    }

    private void AllocateLocalIdLocked(MuxChannel channel)
    {
        if (_local.Count - _free.Count >= Options.MaxChannels)
        {
            throw new MultiplexerException(MultiplexerError.LimitExceeded, $"At most {Options.MaxChannels} channels may be open.");
        }

        int index;
        if (_free.Count > 0)
        {
            index = _free.Pop();
            _local[index] = channel;
        }
        else
        {
            index = _local.Count;
            _local.Add(channel);
        }

        channel.LocalId = index + 1;
    }

    private void ReleaseLocalIdLocked(int localId)
    {
        _local[localId - 1] = null;
        _free.Push(localId - 1);
    }

    private void AcceptLocked(MuxChannel channel, ReadOnlyMemory<byte> handshake, bool slot)
    {
        channel.LocalHandshake = handshake.ToArray();
        AllocateLocalIdLocked(channel);
        byte[] frame;
        try
        {
            frame = EncodeOpen(channel);
        }
        catch
        {
            ReleaseLocalIdLocked(channel.LocalId);
            channel.LocalId = 0;
            throw;
        }

        var info = _infos[Key(channel.Protocol, channel.IdBytes)];
        info.Incoming.Remove(channel.RemoteId);
        CollectInfo(info);
        _pendingIncoming--;
        if (slot)
        {
            Enqueue(frame, slot: true);
        }
        else
        {
            TryEnqueueControlLocked(frame);
        }

        channel.State = ChannelState.Open;
        channel.MarkOpen();
    }

    private void RemovePendingLocked(MuxChannel channel)
    {
        _remote[channel.RemoteId - 1] = null;
        if (_infos.TryGetValue(Key(channel.Protocol, channel.IdBytes), out var info))
        {
            info.Incoming.Remove(channel.RemoteId);
            CollectInfo(info);
        }

        _pendingIncoming--;
    }

    private void Enqueue(byte[] frame, bool slot) => _sendQueue.Writer.TryWrite(new OutgoingFrame(frame, slot));

    // Control frames never wait, so the read loop cannot block on the send queue; a peer that keeps provoking control
    // replies without reading fails the multiplexer instead of growing the queue.
    private void TryEnqueueControlLocked(byte[] frame)
    {
        if (_closed)
        {
            return;
        }

        if (Interlocked.Increment(ref _queuedControl) > Options.MaxQueuedControlFrames)
        {
            Interlocked.Decrement(ref _queuedControl);
            _controlOverflow = true;
            return;
        }

        Enqueue(frame, slot: false);
    }

    private void ThrowIfClosedLocked()
    {
        if (_closed)
        {
            throw new MultiplexerException(MultiplexerError.MultiplexerClosed, "The multiplexer is closed.", _failure);
        }
    }

    private (List<MuxChannel> Channels, List<ChannelListener> Listeners) DetachAllLocked()
    {
        var channels = new List<MuxChannel>();
        foreach (var channel in _local.Concat(_remote))
        {
            if (channel is not null && channel.State != ChannelState.Closed && !channels.Contains(channel))
            {
                channels.Add(channel);
            }
        }

        foreach (var channel in channels)
        {
            channel.State = ChannelState.Closed;
        }

        _local.Clear();
        _remote.Clear();
        _free.Clear();
        _infos.Clear();
        _pendingIncoming = 0;
        var listeners = _listeners.Values.ToList();
        _listeners.Clear();
        return (channels, listeners);
    }

    private static void Finish(List<MuxChannel> channels, List<ChannelListener> listeners, ChannelCloseReason reason, Exception? error)
    {
        foreach (var channel in channels)
        {
            channel.MarkClosed(reason, error);
        }

        foreach (var listener in listeners)
        {
            listener.Complete();
        }
    }

    // Closes all channels once; returns false if already closed.
    private bool Shutdown(ChannelCloseReason reason, Exception? error)
    {
        List<MuxChannel> channels;
        List<ChannelListener> listeners;
        lock (_sync)
        {
            if (_closed)
            {
                return false;
            }

            _closed = true;
            _failure = error;
            (channels, listeners) = DetachAllLocked();
        }

        Finish(channels, listeners, reason, error);
        _sendQueue.Writer.TryComplete();
        return true;
    }

    private Task Teardown(bool graceful)
    {
        lock (_sync)
        {
            return _teardown ??= Task.Run(() => TeardownCoreAsync(graceful));
        }
    }

    private async Task TeardownCoreAsync(bool graceful)
    {
        if (graceful && Volatile.Read(ref _started) != 0)
        {
            try
            {
                await _writeLoop.WaitAsync(Options.CloseTimeout).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);
        if (_ownsStream)
        {
            try
            {
                await _stream.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
            }
        }

        await Task.WhenAll(_readLoop, _writeLoop).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (_failure is { } failure)
        {
            _completion.TrySetException(failure);
            _completion.Task.Exception?.Handle(static _ => true);
        }
        else
        {
            _completion.TrySetResult();
        }
    }

    // Fails the multiplexer: every channel closes with the error and the session is closed without waiting.
    private void Fail(Exception error)
    {
        if (!Shutdown(ChannelCloseReason.MultiplexerFailed, error))
        {
            return;
        }

        if (error is MultiplexerException { Error: MultiplexerError.ProtocolViolation or MultiplexerError.LimitExceeded })
        {
            LogPeerFailure(_logger, error.Message);
        }
        else
        {
            LogSessionFailure(_logger, error.GetType().Name);
        }

        _ = Teardown(graceful: false);
    }

    // The peer ended the session cleanly: channels close as if the peer closed them.
    private void EndOfSession()
    {
        if (Shutdown(ChannelCloseReason.MultiplexerClosed, null))
        {
            LogSessionEnded(_logger);
        }

        _ = Teardown(graceful: true);
    }

    private void FailIfControlOverflowed()
    {
        if (Volatile.Read(ref _controlOverflow))
        {
            Fail(new MultiplexerException(MultiplexerError.LimitExceeded, "Too many control frames are queued; the peer is not reading."));
        }
    }
    private async Task WriteLoopAsync()
    {
        var coalesce = new byte[CoalesceBufferSize];
        var reader = _sendQueue.Reader;
        try
        {
            if (_sessionPreamble)
            {
                await _stream.WriteAsync(new[] { SessionFormatVersion }, _shutdown.Token).ConfigureAwait(false);
                await _stream.FlushAsync(_shutdown.Token).ConfigureAwait(false);
            }

            while (await reader.WaitToReadAsync(_shutdown.Token).ConfigureAwait(false))
            {
                var filled = 0;
                while (reader.TryRead(out var frame))
                {
                    if (frame.Slot)
                    {
                        _sendSlots.Release();
                    }
                    else
                    {
                        Interlocked.Decrement(ref _queuedControl);
                    }

                    var data = frame.Data;
                    if (data.Length > coalesce.Length - filled && filled > 0)
                    {
                        await _stream.WriteAsync(coalesce.AsMemory(0, filled), _shutdown.Token).ConfigureAwait(false);
                        filled = 0;
                    }

                    if (data.Length > coalesce.Length)
                    {
                        await _stream.WriteAsync(data, _shutdown.Token).ConfigureAwait(false);
                        continue;
                    }

                    data.CopyTo(coalesce.AsSpan(filled));
                    filled += data.Length;
                }

                if (filled > 0)
                {
                    await _stream.WriteAsync(coalesce.AsMemory(0, filled), _shutdown.Token).ConfigureAwait(false);
                }

                await _stream.FlushAsync(_shutdown.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or NotSupportedException)
        {
            Fail(SessionError("Writing to the session failed.", ex));
        }
    }

    private static MultiplexerException SessionError(string message, Exception ex) =>
        ex is ResumableSessionException { Error: ResumableSessionError.RecoveryWindowExpired or ResumableSessionError.SessionUnknown }
            ? new MultiplexerException(MultiplexerError.TransportLost, "The transport was lost and the session could not be recovered; operations without a response have an unknown outcome.", ex)
            : new MultiplexerException(MultiplexerError.SessionFailed, message, ex);

    private async Task ReadLoopAsync()
    {
        var buffer = new FrameReader(_stream, ReadBufferSize);
        var header = new byte[3];
        try
        {
            if (_sessionPreamble)
            {
                var version = new byte[1];
                if (!await buffer.ReadExactAsync(version, allowEnd: true, _shutdown.Token).ConfigureAwait(false))
                {
                    EndOfSession();
                    return;
                }

                if (version[0] != SessionFormatVersion)
                {
                    throw new MultiplexerException(MultiplexerError.ProtocolViolation, $"Unsupported multiplexer session format {version[0]}; expected {SessionFormatVersion}.");
                }
            }

            while (true)
            {
                if (!await buffer.ReadExactAsync(header, allowEnd: true, _shutdown.Token).ConfigureAwait(false))
                {
                    EndOfSession();
                    return;
                }

                var length = header[0] | (header[1] << 8) | (header[2] << 16);
                if (length > Options.MaxFrameBytes)
                {
                    throw new MultiplexerException(MultiplexerError.LimitExceeded, $"The peer sent a {length}-byte frame; the limit is {Options.MaxFrameBytes}.");
                }

                if (length == 0)
                {
                    continue;
                }

                var frame = new byte[length];
                await buffer.ReadExactAsync(frame, allowEnd: false, _shutdown.Token).ConfigureAwait(false);
                var reader = new CompactEncoding.Reader(frame);
                await DecodeAsync(reader.ReadUint(), reader, batched: false).ConfigureAwait(false);
                FailIfControlOverflowed();
            }
        }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested)
        {
        }
        catch (MultiplexerException ex)
        {
            Fail(ex);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or NotSupportedException)
        {
            if (!Volatile.Read(ref _closed))
            {
                Fail(SessionError("Reading the session failed.", ex));
            }
        }
    }

    private async ValueTask DecodeAsync(ulong remoteId, CompactEncoding.Reader reader, bool batched)
    {
        var type = reader.ReadUint();
        if (remoteId == 0)
        {
            await DecodeControlAsync(type, reader, batched).ConfigureAwait(false);
            return;
        }

        if (type > uint.MaxValue)
        {
            return;
        }

        MuxChannel? channel = null;
        lock (_sync)
        {
            if (remoteId <= (ulong)_remote.Count)
            {
                channel = _remote[(int)remoteId - 1];
            }
        }

        // Messages for unknown or closed channels are ignored, as in Protomux (they may have been in flight).
        if (channel is null)
        {
            return;
        }

        var message = new MuxMessage((uint)type, reader.ReadRest());
        if (channel.WaitWhenFull)
        {
            await channel.Queue.EnqueueAsync(message, _shutdown.Token).ConfigureAwait(false);
        }
        else if (!channel.Queue.TryEnqueue(message))
        {
            CloseOverflowed(channel);
        }
    }

    // A plain channel the application does not read is closed on its own; the rest of the session keeps flowing.
    private void CloseOverflowed(MuxChannel channel)
    {
        ChannelCloseReason reason;
        lock (_sync)
        {
            if (_closed)
            {
                return;
            }

            switch (channel.State)
            {
                case ChannelState.Open:
                    TryEnqueueControlLocked(EncodeControl(3, (ulong)channel.LocalId));
                    _remote[channel.RemoteId - 1] = null;
                    ReleaseLocalIdLocked(channel.LocalId);
                    reason = ChannelCloseReason.ReceiveBufferOverflow;
                    break;
                case ChannelState.Pending:
                    RemovePendingLocked(channel);
                    TryEnqueueControlLocked(EncodeControl(2, (ulong)channel.RemoteId));
                    reason = ChannelCloseReason.Rejected;
                    break;
                default:
                    return;
            }

            channel.State = ChannelState.Closed;
        }

        LogChannelOverflow(_logger, channel.Protocol);
        channel.MarkClosed(reason, new MultiplexerException(MultiplexerError.LimitExceeded, $"The receive buffer of channel '{channel.Protocol}' overflowed; the channel was closed."));
    }

    private async ValueTask DecodeControlAsync(ulong type, CompactEncoding.Reader reader, bool batched)
    {
        switch (type)
        {
            case 0:
                if (batched)
                {
                    throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Nested batch.");
                }

                var remoteId = reader.ReadUint();
                while (!reader.End)
                {
                    var length = reader.ReadUint();
                    if (length == 0)
                    {
                        remoteId = reader.ReadUint();
                        continue;
                    }

                    if (length > (ulong)reader.Remaining)
                    {
                        throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Truncated batch entry.");
                    }

                    await DecodeAsync(remoteId, reader.Slice((int)length), batched: true).ConfigureAwait(false);
                }

                break;
            case 1:
                OnOpen(reader);
                break;
            case 2:
                OnReject(reader);
                break;
            case 3:
                OnClose(reader);
                break;
            default:
                // Unknown control messages are ignored, as in Protomux.
                break;
        }
    }

    private void OnOpen(CompactEncoding.Reader reader)
    {
        var remoteId = reader.ReadUint();
        var protocol = reader.ReadString(Options.MaxProtocolNameBytes);
        var id = reader.ReadBuffer(Options.MaxChannelIdBytes);
        var handshake = reader.ReadRest();
        if (remoteId == 0 || remoteId > int.MaxValue)
        {
            throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Invalid channel identifier in open.");
        }

        var idBytes = id.IsEmpty ? null : id.ToArray();
        ChannelListener? listener = null;
        MuxChannel? pending = null;
        MuxChannel? paired = null;
        lock (_sync)
        {
            if (_closed)
            {
                return;
            }

            // The peer allocates the lowest free identifier, so it can only skip identifiers this side rejected without
            // recording them, which happens only above MaxRemoteChannels.
            var rid = (int)remoteId - 1;
            if (rid < _remote.Count ? _remote[rid] is not null : rid > _remote.Count && _remote.Count < Options.MaxRemoteChannels)
            {
                throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Invalid open message.");
            }

            // Peer-initiated opens are bounded by MaxRemoteChannels; opens answering this side's own opens are bounded by
            // MaxChannels, so a side that opens many channels is not rejected by its own limit.
            var info = GetInfo(protocol, idBytes);
            var limit = info.Outgoing.Count > 0 ? Options.MaxRemoteChannels + Options.MaxChannels : Options.MaxRemoteChannels;
            if (rid >= limit)
            {
                CollectInfo(info);
                TryEnqueueControlLocked(EncodeControl(2, remoteId));
                return;
            }

            while (_remote.Count <= rid)
            {
                _remote.Add(null);
            }

            if (handshake.Length > Options.MaxHandshakeBytes)
            {
                CollectInfo(info);
                TryEnqueueControlLocked(EncodeControl(2, remoteId));
                return;
            }

            if (info.Outgoing.Count > 0)
            {
                var localId = info.Outgoing.First!.Value;
                info.Outgoing.RemoveFirst();
                CollectInfo(info);
                var channel = _local[localId - 1];
                if (channel is null)
                {
                    // Closed before the peer's open arrived; the identifier can now be reused.
                    _free.Push(localId - 1);
                    return;
                }

                _remote[rid] = channel;
                channel.RemoteId = (int)remoteId;
                channel.RemoteHandshake = handshake.ToArray();
                channel.State = ChannelState.Open;
                paired = channel;
            }
            else if (_listeners.TryGetValue(protocol, out listener) && _pendingIncoming < Options.MaxPendingIncomingChannels)
            {
                pending = new MuxChannel(this, protocol, idBytes, ChannelState.Pending) { RemoteId = (int)remoteId, RemoteHandshake = handshake.ToArray() };
                _remote[rid] = pending;
                info.Incoming.AddLast((int)remoteId);
                _pendingIncoming++;
            }
            else
            {
                CollectInfo(info);
                TryEnqueueControlLocked(EncodeControl(2, remoteId));
                return;
            }
        }

        if (paired is not null)
        {
            paired.MarkOpen();
        }
        else
        {
            listener!.Enqueue(new IncomingChannelRequest(pending!));
        }
    }

    private void OnReject(CompactEncoding.Reader reader)
    {
        var localId = reader.ReadUint();
        MuxChannel? channel = null;
        lock (_sync)
        {
            if (_closed)
            {
                return;
            }

            var found = false;
            if (localId is > 0 and <= int.MaxValue)
            {
                foreach (var info in _infos.Values)
                {
                    if (info.Outgoing.Remove((int)localId))
                    {
                        CollectInfo(info);
                        found = true;
                        break;
                    }
                }
            }

            if (!found)
            {
                throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Invalid reject message.");
            }

            channel = _local[(int)localId - 1];
            ReleaseLocalIdLocked((int)localId);
            if (channel is not null)
            {
                channel.State = ChannelState.Closed;
            }
        }

        channel?.MarkClosed(ChannelCloseReason.Rejected, null);
    }

    private void OnClose(CompactEncoding.Reader reader)
    {
        var remoteId = reader.ReadUint();
        MuxChannel? channel;
        ChannelCloseReason reason;
        lock (_sync)
        {
            if (_closed || remoteId == 0 || remoteId > (ulong)_remote.Count)
            {
                return;
            }

            channel = _remote[(int)remoteId - 1];
            if (channel is null)
            {
                return;
            }

            if (channel.State == ChannelState.Pending)
            {
                // Closed by the peer before it was accepted: reject it so the peer releases its identifier.
                RemovePendingLocked(channel);
                TryEnqueueControlLocked(EncodeControl(2, remoteId));
                reason = ChannelCloseReason.Rejected;
            }
            else
            {
                _remote[(int)remoteId - 1] = null;
                ReleaseLocalIdLocked(channel.LocalId);
                reason = ChannelCloseReason.Remote;
            }

            channel.State = ChannelState.Closed;
        }

        channel.MarkClosed(reason, null);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Multiplexer closed: the peer violated the protocol or a limit ({Reason}).")]
    private static partial void LogPeerFailure(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Multiplexer closed: session failure ({ExceptionType}).")]
    private static partial void LogSessionFailure(ILogger logger, string exceptionType);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Multiplexer closed: the peer ended the session.")]
    private static partial void LogSessionEnded(ILogger logger);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Channel '{Protocol}' closed: its receive buffer overflowed.")]
    private static partial void LogChannelOverflow(ILogger logger, string protocol);

    private readonly record struct OutgoingFrame(byte[] Data, bool Slot);

    private sealed class ProtocolInfo(string key)
    {
        public string Key { get; } = key;

        /// <summary>Local identifiers of channels opened by this side, waiting for the peer's open (FIFO).</summary>
        public LinkedList<int> Outgoing { get; } = new();

        /// <summary>Remote identifiers of peer opens waiting for this side (FIFO).</summary>
        public LinkedList<int> Incoming { get; } = new();
    }

    private sealed class FrameReader(Stream stream, int bufferSize)
    {
        private readonly byte[] _buffer = new byte[bufferSize];
        private int _start;
        private int _end;

        /// <summary>Fills <paramref name="destination"/>; returns false at a clean end of stream before any byte if allowed.</summary>
        public async ValueTask<bool> ReadExactAsync(Memory<byte> destination, bool allowEnd, CancellationToken cancellationToken)
        {
            var copied = 0;
            while (copied < destination.Length)
            {
                if (_start == _end)
                {
                    var wanted = destination.Length - copied;
                    if (wanted >= _buffer.Length)
                    {
                        var direct = await stream.ReadAsync(destination[copied..], cancellationToken).ConfigureAwait(false);
                        if (direct == 0)
                        {
                            return EndOfStream(copied, allowEnd);
                        }

                        copied += direct;
                        continue;
                    }

                    _start = 0;
                    _end = await stream.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
                    if (_end == 0)
                    {
                        return EndOfStream(copied, allowEnd);
                    }
                }

                var count = Math.Min(_end - _start, destination.Length - copied);
                _buffer.AsMemory(_start, count).CopyTo(destination[copied..]);
                _start += count;
                copied += count;
            }

            return true;
        }

        private static bool EndOfStream(int copied, bool allowEnd)
        {
            if (copied == 0 && allowEnd)
            {
                return false;
            }

            throw new MultiplexerException(MultiplexerError.ProtocolViolation, "The session ended inside a frame.");
        }
    }
}
