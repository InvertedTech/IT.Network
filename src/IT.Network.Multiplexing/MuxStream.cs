using System.Buffers;

namespace IT.Network.Multiplexing;

/// <summary>Options for <see cref="MuxStream"/>.</summary>
public sealed record MuxStreamOptions
{
    /// <summary>
    /// Bytes the peer may send before this side grants more credit; bounds this side's receive buffer. Must not exceed
    /// <see cref="MultiplexerOptions.ChannelReceiveBufferBytes"/>. Default 256 KiB.
    /// </summary>
    public int ReceiveWindowBytes { get; init; } = 256 * 1024;
}

/// <summary>Why a <see cref="MuxStream"/> was aborted. Application codes start at <see cref="Application"/>.</summary>
public enum MuxStreamAbortCode : uint
{
    /// <summary>The stream was disposed or a write was canceled before the stream completed.</summary>
    Canceled = 0,

    /// <summary>The peer violated the stream protocol (for example exceeded its credit).</summary>
    ProtocolViolation = 1,

    /// <summary>First application-defined code.</summary>
    Application = 256,
}

/// <summary>The stream was aborted by either side.</summary>
public sealed class MuxStreamAbortedException : IOException
{
    /// <summary>Creates the exception.</summary>
    public MuxStreamAbortedException(uint code, string reason, bool remote)
        : base($"The stream was aborted by the {(remote ? "peer" : "local side")} (code {code}): {reason}")
    {
        Code = code;
        Reason = reason;
        Remote = remote;
    }

    /// <summary>The abort code.</summary>
    public uint Code { get; }

    /// <summary>The abort reason.</summary>
    public string Reason { get; }

    /// <summary>True if the peer aborted the stream.</summary>
    public bool Remote { get; }
}

/// <summary>
/// A reliable, ordered, flow-controlled byte stream over a <see cref="MuxChannel"/>. Each side grants the other a receive
/// window and returns credit as the application reads, so a slow reader never blocks other channels. Writes wait for
/// credit. <see cref="CompleteWritesAsync"/> sends end-of-stream; the reader sees end of stream (0) only after the peer's
/// explicit end, so truncation by a channel close is reported as an error. The wire format is frozen as version 1
/// (docs/STATUS.md, Phase 6): handshake <c>uint format(1) | uint receiveWindow | raw application handshake</c>;
/// messages 0 data(raw), 1 credit(uint bytes), 2 end, 3 abort(uint code, string reason).
/// </summary>
public sealed class MuxStream : Stream
{
    /// <summary>Longest abort reason in UTF-8 bytes.</summary>
    public const int MaxAbortReasonBytes = 256;

    internal const ulong HandshakeFormat = 1;
    private const uint DataType = 0;
    private const uint CreditType = 1;
    private const uint EndType = 2;
    private const uint AbortType = 3;

    private readonly Lock _gate = new();
    private readonly Queue<ReadOnlyMemory<byte>> _received = new();
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly SemaphoreSlim _readGate = new(1, 1);
    private readonly int _receiveWindow;
    private readonly int _creditThreshold;
    private readonly Task _pump;
    private ReadOnlyMemory<byte> _current;
    private TaskCompletionSource? _readWaiter;
    private TaskCompletionSource? _creditWaiter;
    private long _sendInFlight;
    private int _receiveAllowance;
    private int _consumedSinceCredit;
    private bool _remoteEnded;
    private bool _localEnded;
    private bool _channelClosed;
    private Exception? _error;
    private int _disposed;

    private MuxStream(MuxChannel channel, int receiveWindow, long sendWindow, ReadOnlyMemory<byte> remoteApplicationHandshake)
    {
        Channel = channel;
        _receiveWindow = receiveWindow;
        _receiveAllowance = receiveWindow;
        _creditThreshold = Math.Max(1, receiveWindow / 2);
        SendWindowBytes = sendWindow;
        RemoteApplicationHandshake = remoteApplicationHandshake;
        _pump = Task.Run(PumpAsync);
    }

    /// <summary>The underlying channel.</summary>
    public MuxChannel Channel { get; }

    /// <summary>The peer's receive window: bytes this side may have in flight.</summary>
    public long SendWindowBytes { get; }

    /// <summary>The application part of the peer's handshake.</summary>
    public ReadOnlyMemory<byte> RemoteApplicationHandshake { get; }

    /// <inheritdoc/>
    public override bool CanRead => true;

    /// <inheritdoc/>
    public override bool CanWrite => true;

    /// <inheritdoc/>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    /// <summary>Opens a stream channel (or pairs with the peer's open for the same protocol and id).</summary>
    public static async Task<MuxStream> OpenAsync(
        Multiplexer multiplexer,
        string protocol,
        ReadOnlyMemory<byte> id = default,
        MuxStreamOptions? options = null,
        ReadOnlyMemory<byte> applicationHandshake = default,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(multiplexer);
        var window = ValidateWindow(multiplexer, options);
        var channel = await multiplexer.OpenChannelAsync(protocol, id, EncodeHandshake(window, applicationHandshake.Span), waitWhenFull: true, cancellationToken).ConfigureAwait(false);
        return Create(channel, window);
    }

    /// <summary>Accepts the next stream request from <paramref name="listener"/>; malformed handshakes are rejected and skipped.</summary>
    public static async Task<MuxStream> AcceptAsync(
        ChannelListener listener,
        MuxStreamOptions? options = null,
        ReadOnlyMemory<byte> applicationHandshake = default,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        var window = ValidateWindow(listener.Multiplexer, options);
        var handshake = EncodeHandshake(window, applicationHandshake.Span);
        while (true)
        {
            var request = await listener.AcceptRequestAsync(cancellationToken).ConfigureAwait(false);
            if (!TryDecodeHandshake(request.RemoteHandshake, out _, out _))
            {
                request.Reject();
                continue;
            }

            MuxChannel channel;
            try
            {
                channel = request.Accept(handshake, waitWhenFull: true);
            }
            catch (MultiplexerException ex) when (ex.Error == MultiplexerError.ChannelClosed)
            {
                continue;
            }

            return Create(channel, window);
        }
    }

    /// <summary>Sends end-of-stream. Further writes fail; reading continues until the peer ends.</summary>
    public async Task CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                ThrowIfFailedLocked();
                if (_localEnded)
                {
                    return;
                }

                _localEnded = true;
            }

            await SendControlAsync(EndType, ReadOnlyMemory<byte>.Empty).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }

        CloseIfDone();
    }

    /// <summary>Aborts the stream: both sides' pending and future reads and writes fail with <paramref name="code"/>.</summary>
    public void Abort(uint code, string reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        if (CompactEncoding.Utf8ByteCount(reason) > MaxAbortReasonBytes)
        {
            throw new ArgumentException("The reason is too long.", nameof(reason));
        }

        AbortCore(code, reason, sendToPeer: true);
    }

    /// <inheritdoc/>
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        await _readGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (true)
            {
                Task wait;
                lock (_gate)
                {
                    if (_current.IsEmpty)
                    {
                        _received.TryDequeue(out _current);
                    }

                    if (!_current.IsEmpty)
                    {
                        var count = Math.Min(_current.Length, buffer.Length);
                        _current.Span[..count].CopyTo(buffer.Span);
                        _current = _current[count..];

                        _consumedSinceCredit += count;
                        var credit = 0;
                        if (_consumedSinceCredit >= _creditThreshold && !_remoteEnded && _error is null)
                        {
                            credit = _consumedSinceCredit;
                            _consumedSinceCredit = 0;
                            _receiveAllowance += credit;
                        }

                        if (credit > 0)
                        {
                            SendCreditInBackground(credit);
                        }

                        return count;
                    }

                    ThrowIfFailedLocked();
                    if (_remoteEnded)
                    {
                        return 0;
                    }

                    if (_channelClosed)
                    {
                        throw new IOException("The stream's channel closed before the peer ended the stream.");
                    }

                    _readWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    wait = _readWaiter.Task;
                }

                await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _readGate.Release();
        }
    }

    /// <inheritdoc/>
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                ThrowIfFailedLocked();
                if (_localEnded)
                {
                    throw new InvalidOperationException("Writes were completed.");
                }
            }

            var maxChunk = Channel.MaxPayloadBytes(DataType);
            while (!buffer.IsEmpty)
            {
                int chunk;
                while (true)
                {
                    Task wait;
                    lock (_gate)
                    {
                        ThrowIfFailedLocked();
                        var available = SendWindowBytes - _sendInFlight;
                        if (available > 0)
                        {
                            chunk = (int)Math.Min(Math.Min(available, maxChunk), buffer.Length);
                            _sendInFlight += chunk;
                            break;
                        }

                        _creditWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        wait = _creditWaiter.Task;
                    }

                    try
                    {
                        await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // A partial write leaves the byte stream in an unknown state: abort rather than truncate silently.
                        AbortCore((uint)MuxStreamAbortCode.Canceled, "A write was canceled.", sendToPeer: true);
                        throw;
                    }
                }

                await Channel.SendAsync(DataType, buffer[..chunk], CancellationToken.None).ConfigureAwait(false);
                buffer = buffer[chunk..];
            }
        }
        catch (MultiplexerException ex)
        {
            throw new IOException("The stream's channel failed.", ex);
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <inheritdoc/>
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc/>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <summary>Does nothing: written data is queued on the multiplexer immediately.</summary>
    public override void Flush()
    {
    }

    /// <inheritdoc/>
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>
    /// Closes the stream. If either direction has not ended, the stream is aborted (<see cref="MuxStreamAbortCode.Canceled"/>);
    /// call <see cref="CompleteWritesAsync"/> and read to the end first for a clean close.
    /// </summary>
    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        bool clean;
        lock (_gate)
        {
            clean = _localEnded && _remoteEnded && _error is null;
        }

        if (!clean)
        {
            AbortCore((uint)MuxStreamAbortCode.Canceled, "The stream was disposed.", sendToPeer: true);
        }

        Channel.Close();
        await _pump.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        base.Dispose(disposing);
    }

    internal static bool TryDecodeHandshake(ReadOnlyMemory<byte> handshake, out long window, out ReadOnlyMemory<byte> application)
    {
        window = 0;
        application = default;
        try
        {
            var reader = new CompactEncoding.Reader(handshake);
            if (reader.ReadUint() != HandshakeFormat)
            {
                return false;
            }

            window = reader.ReadInt32(int.MaxValue);
            application = reader.ReadRest();
            return window > 0;
        }
        catch (MultiplexerException)
        {
            return false;
        }
    }

    private static int ValidateWindow(Multiplexer multiplexer, MuxStreamOptions? options)
    {
        var window = (options ?? new MuxStreamOptions()).ReceiveWindowBytes;
        if (window < 1 || window > multiplexer.Options.ChannelReceiveBufferBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "ReceiveWindowBytes must be between 1 and the multiplexer's ChannelReceiveBufferBytes.");
        }

        return window;
    }

    internal static byte[] EncodeHandshake(int window, ReadOnlySpan<byte> application)
    {
        var buffer = new byte[CompactEncoding.UintLength(HandshakeFormat) + CompactEncoding.UintLength((ulong)window) + application.Length];
        var offset = CompactEncoding.WriteUint(buffer, HandshakeFormat);
        offset += CompactEncoding.WriteUint(buffer.AsSpan(offset), (ulong)window);
        application.CopyTo(buffer.AsSpan(offset));
        return buffer;
    }

    private static MuxStream Create(MuxChannel channel, int window)
    {
        if (!TryDecodeHandshake(channel.RemoteHandshake, out var sendWindow, out var application))
        {
            channel.Close();
            throw new MultiplexerException(MultiplexerError.NegotiationFailed, "The peer's stream handshake is malformed.");
        }

        if (channel.Multiplexer.Resumable is { } resumable)
        {
            // Bound per-channel retransmission state, whatever window the peer advertises (Phase 7).
            sendWindow = Math.Min(sendWindow, resumable.Options.MaxUnackedBytesPerChannel);
        }

        return new MuxStream(channel, window, sendWindow, application);
    }


    private async Task PumpAsync()
    {
        try
        {
            await foreach (var message in Channel.ReadAllAsync().ConfigureAwait(false))
            {
                if (!Handle(message))
                {
                    return;
                }
            }

            lock (_gate)
            {
                _channelClosed = true;
                if (!_remoteEnded)
                {
                    _error ??= new IOException("The stream's channel closed before the peer ended the stream.");
                }

                WakeLocked();
            }
        }
        catch (MultiplexerException ex)
        {
            lock (_gate)
            {
                _channelClosed = true;
                _error ??= new IOException("The stream's multiplexer failed.", ex);
                WakeLocked();
            }
        }
    }

    // Returns false when the stream failed.
    private bool Handle(MuxMessage message)
    {
        string? violation = null;
        switch (message.Type)
        {
            case DataType:
                lock (_gate)
                {
                    if (_error is not null)
                    {
                        return false;
                    }

                    if (_remoteEnded)
                    {
                        violation = "data after end";
                    }
                    else if (message.Payload.Length > _receiveAllowance)
                    {
                        violation = "the peer exceeded its credit";
                    }
                    else if (!message.Payload.IsEmpty)
                    {
                        _receiveAllowance -= message.Payload.Length;
                        _received.Enqueue(message.Payload);
                        WakeLocked();
                    }
                }

                break;
            case CreditType:
                try
                {
                    var reader = new CompactEncoding.Reader(message.Payload);
                    var credit = reader.ReadUint();
                    lock (_gate)
                    {
                        if (credit == 0 || (long)credit > _sendInFlight || !reader.End)
                        {
                            violation = "invalid credit";
                        }
                        else
                        {
                            _sendInFlight -= (long)credit;
                            WakeLocked();
                        }
                    }
                }
                catch (MultiplexerException)
                {
                    violation = "malformed credit";
                }

                break;
            case EndType:
                lock (_gate)
                {
                    if (_remoteEnded || !message.Payload.IsEmpty)
                    {
                        violation = "invalid end";
                    }
                    else
                    {
                        _remoteEnded = true;
                        WakeLocked();
                    }
                }

                if (violation is null)
                {
                    CloseIfDone();
                }

                break;
            case AbortType:
                uint code;
                string reason;
                try
                {
                    var reader = new CompactEncoding.Reader(message.Payload);
                    code = (uint)Math.Min(reader.ReadUint(), uint.MaxValue);
                    reason = reader.ReadString(MaxAbortReasonBytes);
                }
                catch (MultiplexerException)
                {
                    code = (uint)MuxStreamAbortCode.ProtocolViolation;
                    reason = "malformed abort";
                }

                SetError(new MuxStreamAbortedException(code, reason, remote: true));
                Channel.Close();
                return false;
            default:
                violation = $"unknown message type {message.Type}";
                break;
        }

        if (violation is not null)
        {
            AbortCore((uint)MuxStreamAbortCode.ProtocolViolation, "Protocol violation: " + violation, sendToPeer: true);
            return false;
        }

        return true;
    }

    private void AbortCore(uint code, string reason, bool sendToPeer)
    {
        if (!SetError(new MuxStreamAbortedException(code, reason, remote: false)))
        {
            return;
        }

        if (sendToPeer)
        {
            var payload = new byte[CompactEncoding.UintLength(code) + CompactEncoding.StringLength(reason)];
            var offset = CompactEncoding.WriteUint(payload, code);
            CompactEncoding.WriteString(payload.AsSpan(offset), reason);
            _ = SendThenCloseAsync(payload);
        }
        else
        {
            Channel.Close();
        }
    }

    private async Task SendThenCloseAsync(byte[] abortPayload)
    {
        try
        {
            await Channel.SendAsync(AbortType, abortPayload, CancellationToken.None).ConfigureAwait(false);
        }
        catch (MultiplexerException)
        {
        }

        Channel.Close();
    }

    private bool SetError(Exception error)
    {
        lock (_gate)
        {
            if (_error is not null)
            {
                return false;
            }

            _error = error;
            _received.Clear();
            _current = default;
            WakeLocked();
            return true;
        }
    }

    private void SendCreditInBackground(int credit)
    {
        var payload = new byte[CompactEncoding.UintLength((ulong)credit)];
        CompactEncoding.WriteUint(payload, (ulong)credit);
        _ = SendIgnoringClosedAsync(CreditType, payload);
    }

    private async Task SendIgnoringClosedAsync(uint type, byte[] payload)
    {
        try
        {
            await Channel.SendAsync(type, payload, CancellationToken.None).ConfigureAwait(false);
        }
        catch (MultiplexerException)
        {
            // The channel closed; the pump reports the failure.
        }
    }

    private async Task SendControlAsync(uint type, ReadOnlyMemory<byte> payload)
    {
        try
        {
            await Channel.SendAsync(type, payload, CancellationToken.None).ConfigureAwait(false);
        }
        catch (MultiplexerException ex)
        {
            throw new IOException("The stream's channel failed.", ex);
        }
    }

    private void CloseIfDone()
    {
        bool done;
        lock (_gate)
        {
            done = _localEnded && _remoteEnded && _error is null;
        }

        if (done)
        {
            // Both ends were sent and the remaining received data is already buffered here.
            Channel.Close();
        }
    }

    private void ThrowIfFailedLocked()
    {
        if (_error is { } error)
        {
            throw error is MuxStreamAbortedException aborted
                ? new MuxStreamAbortedException(aborted.Code, aborted.Reason, aborted.Remote)
                : new IOException(error.Message, error.InnerException);
        }

        ObjectDisposedException.ThrowIf(_disposed != 0, this);
    }

    private void WakeLocked()
    {
        _readWaiter?.TrySetResult();
        _readWaiter = null;
        _creditWaiter?.TrySetResult();
        _creditWaiter = null;
    }
}
