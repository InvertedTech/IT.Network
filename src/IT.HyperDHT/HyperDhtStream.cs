using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Channels;

using IT.HyperDHT.Native.Interop;

using Microsoft.Extensions.Logging;

namespace IT.HyperDHT;

/// <summary>
/// The native side of one encrypted stream. Every native pointer access happens on the loop thread; managed readers
/// and writers interact through a channel, a semaphore and task completions that never run continuations inline.
/// </summary>
/// <remarks>
/// Receive: each native message is copied into a new array and queued. When more than <see cref="PauseThreshold"/>
/// bytes are queued the native stream is paused (the peer's congestion window closes); reading below
/// <see cref="ResumeThreshold"/> resumes it.
/// Send: writes are split into chunks of at most <see cref="MaxChunk"/> bytes. Native code copies each chunk during
/// the call. At most <see cref="MaxInFlightChunks"/> chunks may await their transport acknowledgement (drain).
/// </remarks>
internal sealed class StreamCore : NativeOperation
{
    internal const int MaxChunk = 64 * 1024;
    internal const int MaxInFlightChunks = 16;
    internal const long PauseThreshold = 1024 * 1024;
    internal const long ResumeThreshold = 256 * 1024;

    private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
    {
        SingleReader = true,
        SingleWriter = true,
    });

    private readonly SemaphoreSlim _writeSlots = new(MaxInFlightChunks, MaxInFlightChunks);
    private readonly TaskCompletionSource _opened = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _closedCts = new();
    private unsafe hyperdht_stream_s* _stream; // loop thread only; null once closed (native frees it after on_close)
    private long _buffered;
    private volatile bool _paused; // written on the loop thread only
    private int _resumeScheduled;
    private int _isClosed;
    private byte[]? _current; // reader only
    private int _offset; // reader only

    private unsafe StreamCore(HyperDhtNode node, hyperdht_connection_t* connection)
        : base(node)
    {
        RemotePublicKey = ((ReadOnlySpan<byte>)connection->remote_public_key).ToArray();
        HandshakeHash = ((ReadOnlySpan<byte>)connection->handshake_hash).ToArray();
        IsInitiator = connection->is_initiator != 0;
        var host = Marshal.PtrToStringUTF8((nint)Unsafe.AsPointer(ref connection->peer_host[0]));
        RemoteEndPoint = IPAddress.TryParse(host, out var address) ? new IPEndPoint(address, connection->peer_port) : null;
    }

    public byte[] RemotePublicKey { get; }

    public byte[] HandshakeHash { get; }

    public bool IsInitiator { get; }

    public IPEndPoint? RemoteEndPoint { get; }

    public Task Opened => _opened.Task;

    public Task Closed => _closed.Task;

    public bool IsClosed => Volatile.Read(ref _isClosed) != 0;

    /// <summary>
    /// Opens the native stream. Must run synchronously inside the connect or connection callback (native contract).
    /// Returns <see langword="null"/> if the native open failed.
    /// </summary>
    public static unsafe StreamCore? Open(HyperDhtNode node, hyperdht_s* dht, hyperdht_connection_t* connection)
    {
        var core = new StreamCore(node, connection);
        var stream = HyperDhtNative.hyperdht_stream_open(dht, connection, &OnOpen, &OnData, &OnClose, core.UserData);
        if (stream is null)
        {
            core.HandleClosed();
            return null;
        }

        if (!core.IsClosed)
        {
            core._stream = stream;
        }

        return core;
    }

    public override void OnNodeShutdown() => AbortOnLoop();

    public override void OnLoopStopped(Exception reason) => HandleClosed();

    /// <summary>Loop thread: abort immediately (<c>hyperdht_stream_destroy</c>). Idempotent.</summary>
    public unsafe void AbortOnLoop()
    {
        var stream = _stream;
        if (stream is null)
        {
            return;
        }

        HyperDhtNative.hyperdht_stream_destroy(stream);

        // on_close normally fired inside destroy; the handle is freed either way.
        HandleClosed();
    }

    public async Task AbortAsync()
    {
        try
        {
            await Node.Loop.InvokeAsync(AbortOnLoop).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // The node is tearing down; it aborts every stream itself.
        }

        await _closed.Task.ConfigureAwait(false);
    }

    public async Task CloseAsync(CancellationToken cancellationToken)
    {
        try
        {
            await FlushAsync(cancellationToken).ConfigureAwait(false);
            await Node.Loop.InvokeAsync(GracefulCloseOnLoop, cancellationToken).ConfigureAwait(false);
            await _closed.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            await _closed.Task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await AbortAsync().ConfigureAwait(false);
            throw;
        }
        catch (IOException)
        {
            // Already closed with unacknowledged writes: the close is complete, but report the data loss.
            await AbortAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        while (_current is null)
        {
            if (!await _incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return 0;
            }

            if (_incoming.Reader.TryRead(out var chunk) && chunk.Length > 0)
            {
                _current = chunk;
                _offset = 0;
            }
        }

        var count = Math.Min(buffer.Length, _current.Length - _offset);
        _current.AsSpan(_offset, count).CopyTo(buffer.Span);
        _offset += count;
        if (_offset == _current.Length)
        {
            _current = null;
        }

        Consumed(count);
        return count;
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        while (!buffer.IsEmpty)
        {
            var chunk = buffer[..Math.Min(MaxChunk, buffer.Length)];
            await AcquireSlotAsync(cancellationToken).ConfigureAwait(false);
            int rc;
            try
            {
                rc = await Node.Loop.InvokeAsync(() => SubmitOnLoop(chunk), CancellationToken.None).ConfigureAwait(false);
            }
            catch (ObjectDisposedException ex)
            {
                _writeSlots.Release();
                throw new IOException("The HyperDHT node has been disposed.", ex);
            }

            if (rc != 0)
            {
                _writeSlots.Release();
                throw new IOException(
                    "The stream write failed.",
                    HyperDhtException.Create("hyperdht_stream_write_with_drain", HyperDhtErrorDomain.StreamWrite, rc));
            }

            buffer = buffer[chunk.Length..];
        }
    }

    /// <summary>Waits until every submitted write has been acknowledged by the transport.</summary>
    public async Task FlushAsync(CancellationToken cancellationToken)
    {
        var acquired = 0;
        try
        {
            for (; acquired < MaxInFlightChunks; acquired++)
            {
                await AcquireSlotAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            if (acquired > 0)
            {
                _writeSlots.Release(acquired);
            }
        }
    }

    private async Task AcquireSlotAsync(CancellationToken cancellationToken)
    {
        if (_writeSlots.Wait(0))
        {
            return;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closedCts.Token);
        try
        {
            await _writeSlots.WaitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IOException("The stream closed before all writes were acknowledged.");
        }
    }

    private unsafe int SubmitOnLoop(ReadOnlyMemory<byte> chunk)
    {
        var stream = _stream;
        if (stream is null)
        {
            return -1;
        }

        using var pin = chunk.Pin();
        return HyperDhtNative.hyperdht_stream_write_with_drain(stream, (byte*)pin.Pointer, (nuint)chunk.Length, &OnDrain, UserData);
    }

    private unsafe void GracefulCloseOnLoop()
    {
        var stream = _stream;
        if (stream is not null)
        {
            HyperDhtNative.hyperdht_stream_close(stream);
        }
    }

    public async Task<HyperDhtStreamPath> GetPathAsync(CancellationToken cancellationToken)
    {
        int path;
        try
        {
            path = await Node.Loop.InvokeAsync(PathOnLoop, cancellationToken).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            path = -1;
        }

        return path switch
        {
            0 => HyperDhtStreamPath.Direct,
            1 => HyperDhtStreamPath.Relayed,
            2 => HyperDhtStreamPath.UpgradedToDirect,
            _ => throw new IOException("The HyperDHT stream is closed."),
        };
    }

    private unsafe int PathOnLoop()
    {
        var stream = _stream;
        return stream is null ? -1 : HyperDhtNative.hyperdht_stream_path(stream);
    }

    private void Consumed(int count)
    {
        var remaining = Interlocked.Add(ref _buffered, -count);
        if (_paused && remaining <= ResumeThreshold && Interlocked.Exchange(ref _resumeScheduled, 1) == 0)
        {
            _ = ResumeAsync();
        }
    }

    private async Task ResumeAsync()
    {
        try
        {
            await Node.Loop.InvokeAsync(ResumeOnLoop).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // Node teardown; nothing to resume.
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(Node.Logger, "stream resume", ex);
        }
    }

    private unsafe void ResumeOnLoop()
    {
        Volatile.Write(ref _resumeScheduled, 0);
        if (_paused && _stream is not null && Volatile.Read(ref _buffered) <= ResumeThreshold)
        {
            HyperDhtNative.hyperdht_stream_resume(_stream);
            _paused = false;
        }
    }

    private unsafe void Receive(ReadOnlySpan<byte> data)
    {
        if (IsClosed)
        {
            return;
        }

        _incoming.Writer.TryWrite(data.ToArray());
        var total = Interlocked.Add(ref _buffered, data.Length);
        if (total >= PauseThreshold && !_paused && _stream is not null)
        {
            HyperDhtNative.hyperdht_stream_pause(_stream);
            _paused = true;
        }
    }

    private unsafe void HandleClosed()
    {
        if (Interlocked.Exchange(ref _isClosed, 1) != 0)
        {
            return;
        }

        _stream = null;
        _incoming.Writer.TryComplete();
        _opened.TrySetException(new IOException("The stream closed before it opened."));
        _ = _opened.Task.Exception; // observed: a closed-before-open stream is reported through the caller's own path
        _closed.TrySetResult();
        _ = _closedCts.CancelAsync();
        Release();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnOpen(void* userdata)
    {
        Find<StreamCore>(userdata)?._opened.TrySetResult();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnData(byte* data, nuint length, void* userdata)
    {
        var core = Find<StreamCore>(userdata);
        if (core is null || length == 0)
        {
            return;
        }

        try
        {
            core.Receive(new ReadOnlySpan<byte>(data, checked((int)length)));
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(core.Node.Logger, "stream data", ex);
            core.AbortOnLoop();
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnClose(void* userdata)
    {
        var core = Find<StreamCore>(userdata);
        if (core is null)
        {
            return;
        }

        try
        {
            core.HandleClosed();
        }
        catch (Exception ex)
        {
            HyperDhtLog.CallbackFailed(core.Node.Logger, "stream close", ex);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnDrain(hyperdht_stream_s* stream, void* userdata)
    {
        var core = Find<StreamCore>(userdata);
        if (core is null)
        {
            return;
        }

        try
        {
            core._writeSlots.Release();
        }
        catch (SemaphoreFullException ex)
        {
            HyperDhtLog.CallbackFailed(core.Node.Logger, "stream drain", ex);
        }
    }
}

/// <summary>
/// A bidirectional encrypted HyperDHT stream (Noise handshake + SecretStream, XChaCha20-Poly1305). The transport
/// encryption is classical, not post-quantum.
/// </summary>
/// <remarks>
/// <para>Each <see cref="WriteAsync(ReadOnlyMemory{byte}, CancellationToken)"/> completes once its data is queued with
/// bounded in-flight memory; <see cref="FlushAsync(CancellationToken)"/> waits until the peer's transport has
/// acknowledged every write. Cancelling a write that is already partly submitted leaves the stream's contents
/// indeterminate; abort the stream in that case.</para>
/// <para>Reads return 0 once the stream has closed. The native API does not distinguish a graceful close from an
/// abort. A peer's graceful close also ends this side: the native stream does not support half-close.</para>
/// <para><see cref="CloseAsync"/> flushes and closes gracefully. Dispose aborts immediately and discards any
/// unacknowledged data. Only one read and one write may be outstanding at a time.</para>
/// </remarks>
public sealed class HyperDhtStream : Stream
{
    private readonly StreamCore _core;
    private int _disposed;

    internal HyperDhtStream(StreamCore core)
    {
        _core = core;
    }

    /// <summary>The remote peer's 32-byte public key, authenticated by the handshake.</summary>
    public ReadOnlyMemory<byte> RemotePublicKey => _core.RemotePublicKey;

    /// <summary>The 64-byte Noise handshake hash, for channel binding at higher layers.</summary>
    public ReadOnlyMemory<byte> HandshakeHash => _core.HandshakeHash;

    /// <summary>The peer's address as reported by the transport, when it is known.</summary>
    public IPEndPoint? RemoteEndPoint => _core.RemoteEndPoint;

    /// <summary>Whether this side initiated the connection.</summary>
    public bool IsInitiator => _core.IsInitiator;

    /// <summary>Whether the native stream has closed.</summary>
    public bool IsClosed => _core.IsClosed;

    /// <summary>Completes when the native stream has closed, for any reason.</summary>
    public Task Completion => _core.Closed;

    /// <summary>
    /// Reports the network path the stream is currently using. A relayed stream can move to the direct path on its
    /// own when a later holepunch succeeds; it then reports <see cref="HyperDhtStreamPath.UpgradedToDirect"/>.
    /// </summary>
    /// <param name="cancellationToken">Cancels the query.</param>
    /// <exception cref="IOException">The stream has closed.</exception>
    public Task<HyperDhtStreamPath> GetPathAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _core.GetPathAsync(cancellationToken);
    }

    /// <inheritdoc />
    public override bool CanRead => Volatile.Read(ref _disposed) == 0;

    /// <inheritdoc />
    public override bool CanWrite => Volatile.Read(ref _disposed) == 0;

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

    /// <summary>Flushes pending writes, then closes gracefully and waits for the native close. Cancellation aborts.</summary>
    /// <param name="cancellationToken">Aborts the stream when cancelled.</param>
    /// <exception cref="IOException">The stream closed before all writes were acknowledged.</exception>
    public Task CloseAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _core.CloseAsync(cancellationToken);
    }

    /// <inheritdoc />
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _core.ReadAsync(buffer, cancellationToken);
    }

    /// <inheritdoc />
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc />
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <inheritdoc />
    public override int Read(Span<byte> buffer)
    {
        var rented = new byte[buffer.Length];
        var read = ReadAsync(rented).AsTask().GetAwaiter().GetResult();
        rented.AsSpan(0, read).CopyTo(buffer);
        return read;
    }

    /// <inheritdoc />
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _core.WriteAsync(buffer, cancellationToken);
    }

    /// <inheritdoc />
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <inheritdoc />
    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc />
    public override void Write(ReadOnlySpan<byte> buffer) =>
        WriteAsync(buffer.ToArray()).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc />
    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        ThrowIfDisposed();
        return _core.FlushAsync(cancellationToken);
    }

    /// <inheritdoc />
    public override void Flush() => FlushAsync(CancellationToken.None).GetAwaiter().GetResult();

    /// <inheritdoc />
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc />
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Aborts the stream (discarding unacknowledged data) and waits for the native close.</summary>
    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            await _core.AbortAsync().ConfigureAwait(false);
        }

        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _core.AbortAsync().GetAwaiter().GetResult();
        }

        base.Dispose(disposing);
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
}
