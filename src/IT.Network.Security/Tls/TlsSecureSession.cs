using System.Buffers;
using IT.Identity.Trust;
using Org.BouncyCastle.Tls;

namespace IT.Network.Security.Tls;

/// <summary>
/// A session over a BouncyCastle TLS protocol in non-blocking mode. All protocol calls are serialized by a lock; transport
/// writes are serialized by a gate that readers never wait for, so a writer blocked by backpressure cannot stall reads.
/// </summary>
internal sealed class TlsSecureSession : SecureSession
{
    // Largest TLS 1.3 record (2^14 + 256 ciphertext plus 5 header bytes), rounded up.
    internal const int TransportBufferSize = 17 * 1024;

    private const int MaxPlaintextChunk = 16 * 1024;

    private readonly TlsProtocol _protocol;
    private readonly Stream _transport;
    private readonly int _maxControlBytes;
    private readonly Lock _sync = new();
    private readonly SemaphoreSlim _readGate = new(1, 1);
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly byte[] _readBuffer = new byte[TransportBufferSize];
    private readonly byte[] _writeBuffer = new byte[TransportBufferSize];
    private SecureSessionException? _failure;
    private int _disposed;

    public TlsSecureSession(TlsProtocol protocol, Stream transport, AuthenticatedPeer peer, PeerTrustResult trust, bool isInitiator, SecureSessionOptions options)
        : base(peer, trust, TlsSuite.Parameters, isInitiator)
    {
        _protocol = protocol;
        _transport = transport;
        _maxControlBytes = options.MaxControlBytes;
    }

    public override bool CanRead => Volatile.Read(ref _disposed) == 0;

    public override bool CanWrite => Volatile.Read(ref _disposed) == 0;

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (buffer.IsEmpty)
        {
            return 0;
        }

        await _readGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var controlBytes = 0;
            while (true)
            {
                lock (_sync)
                {
                    ThrowIfFailed();
                    var available = _protocol.GetAvailableInputBytes();
                    if (available > 0)
                    {
                        return ReadPlaintext(buffer.Span, available);
                    }

                    if (_protocol.IsClosed)
                    {
                        return 0;
                    }
                }

                var read = await _transport.ReadAsync(_readBuffer, cancellationToken).ConfigureAwait(false);
                lock (_sync)
                {
                    ThrowIfFailed();
                    try
                    {
                        if (read == 0)
                        {
                            _protocol.CloseInput();
                            continue;
                        }

                        controlBytes += read;
                        if (controlBytes > _maxControlBytes)
                        {
                            throw Fail(new SecureSessionException(SecureSessionError.LimitExceeded, "The peer sent too much data without application data."));
                        }

                        _protocol.OfferInput(_readBuffer, 0, read);
                    }
                    catch (TlsNoCloseNotifyException ex)
                    {
                        throw Fail(new SecureSessionException(SecureSessionError.Truncated, "The transport closed without a secure close.", ex));
                    }
                    catch (IOException ex) when (ex is not SecureSessionException)
                    {
                        throw Fail(new SecureSessionException(SecureSessionError.SessionFailed, "The secure session failed.", ex));
                    }
                }

                await TryWriteOutputAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _readGate.Release();
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (!buffer.IsEmpty)
            {
                var chunk = buffer[..Math.Min(buffer.Length, MaxPlaintextChunk)];
                lock (_sync)
                {
                    ThrowIfFailed();
                    try
                    {
                        _protocol.WriteApplicationData(chunk.Span);
                    }
                    catch (IOException ex) when (ex is not SecureSessionException)
                    {
                        throw Fail(new SecureSessionException(SecureSessionError.SessionFailed, "The secure session failed.", ex));
                    }
                }

                await WriteOutputLockedAsync(cancellationToken).ConfigureAwait(false);
                buffer = buffer[chunk.Length..];
            }
        }
        finally
        {
            _writeGate.Release();
        }

        await TryWriteOutputAsync(cancellationToken).ConfigureAwait(false);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            lock (_sync)
            {
                if (_failure is null && !_protocol.IsClosed)
                {
                    _protocol.Close();
                }
            }

            if (await _writeGate.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false))
            {
                try
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                    await WriteOutputLockedAsync(cts.Token).ConfigureAwait(false);
                }
                finally
                {
                    _writeGate.Release();
                }
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or NotSupportedException)
        {
        }
        finally
        {
            await _transport.DisposeAsync().ConfigureAwait(false);
            GC.SuppressFinalize(this);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        base.Dispose(disposing);
    }

    private int ReadPlaintext(Span<byte> destination, int available)
    {
        var length = Math.Min(destination.Length, available);
        var rented = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            var read = _protocol.ReadInput(rented, 0, length);
            rented.AsSpan(0, read).CopyTo(destination);
            return read;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }

    // Flushes protocol output (for example key update responses or close_notify) unless a writer holds the gate; a
    // writer always re-checks for output after releasing the gate, so nothing is left behind.
    private async Task TryWriteOutputAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            lock (_sync)
            {
                if (_protocol.GetAvailableOutputBytes() == 0)
                {
                    return;
                }
            }

            if (!_writeGate.Wait(0))
            {
                return;
            }

            try
            {
                await WriteOutputLockedAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writeGate.Release();
            }
        }
    }

    // Caller holds _writeGate. A canceled or failed transport write may leave a partial record, so it fails the session.
    private async Task WriteOutputLockedAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                int length;
                lock (_sync)
                {
                    length = _protocol.ReadOutput(_writeBuffer, 0, _writeBuffer.Length);
                }

                if (length == 0)
                {
                    break;
                }

                await _transport.WriteAsync(_writeBuffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
            }

            await _transport.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException && ex is not SecureSessionException)
        {
            lock (_sync)
            {
                Fail(new SecureSessionException(SecureSessionError.SessionFailed, "The transport write failed.", ex));
            }

            throw;
        }
    }

    private SecureSessionException Fail(SecureSessionException failure)
    {
        _failure ??= failure;
        return failure;
    }

    private void ThrowIfFailed()
    {
        if (_failure is not null)
        {
            throw new SecureSessionException(_failure.Error, _failure.Message, _failure);
        }
    }
}
