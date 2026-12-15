using System.Buffers;
using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace IT.Network.Multiplexing;

/// <summary>RPC error codes. Application codes start at <see cref="Application"/>.</summary>
public enum RpcErrorCode : uint
{
    /// <summary>The handler failed; details are not sent to the caller.</summary>
    Internal = 0,

    /// <summary>No handler is registered for the method.</summary>
    MethodNotFound = 1,

    /// <summary>The peer is running its maximum number of concurrent handlers.</summary>
    Busy = 2,

    /// <summary>The request was canceled.</summary>
    Canceled = 3,

    /// <summary>The request payload was invalid.</summary>
    InvalidRequest = 4,

    /// <summary>First application-defined code.</summary>
    Application = 256,
}

/// <summary>An RPC failed with an error response, or a handler reports an application error.</summary>
public sealed class RpcException : Exception
{
    /// <summary>Creates an error for a handler to throw; <paramref name="message"/> is sent to the caller.</summary>
    public RpcException(uint code, string message)
        : this(code, message, remote: false)
    {
    }

    internal RpcException(uint code, string message, bool remote)
        : base(message)
    {
        Code = code;
        Remote = remote;
    }

    /// <summary>The error code; see <see cref="RpcErrorCode"/>.</summary>
    public uint Code { get; }

    /// <summary>True if the error was received from the peer.</summary>
    public bool Remote { get; }
}

/// <summary>Bounds for <see cref="RpcChannel"/>. Defaults were approved by the owner (docs/STATUS.md, Phase 6).</summary>
public sealed record RpcOptions
{
    /// <summary>Outgoing requests awaiting a response; further calls wait. Default 64.</summary>
    public int MaxInFlightRequests { get; init; } = 64;

    /// <summary>Incoming requests handled concurrently; further requests get <see cref="RpcErrorCode.Busy"/>. Default 64.</summary>
    public int MaxConcurrentHandlers { get; init; } = 64;

    /// <summary>Longest method name in UTF-8 bytes. Default 128.</summary>
    public int MaxMethodNameBytes { get; init; } = 128;

    /// <summary>Longest error message in UTF-8 bytes; longer messages are truncated when sent. Default 1024.</summary>
    public int MaxErrorMessageBytes { get; init; } = 1024;

    internal void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxInFlightRequests, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxConcurrentHandlers, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxMethodNameBytes, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxErrorMessageBytes, 16);
    }
}

/// <summary>
/// Request/response calls over a <see cref="MuxChannel"/>. Register handlers, then call <see cref="Start"/>. Requests are
/// never replayed: if the channel closes while a call is pending, the call fails and the request may or may not have run.
/// The wire format is frozen as version 1 (docs/STATUS.md, Phase 6) and is not protomux-rpc compatible:
/// 0 request(uint id, string method, raw payload), 1 response(uint id, raw payload), 2 error(uint id, uint code, string
/// message), 3 cancel(uint id).
/// </summary>
public sealed partial class RpcChannel : IAsyncDisposable
{
    private const uint RequestType = 0;
    private const uint ResponseType = 1;
    private const uint ErrorType = 2;
    private const uint CancelType = 3;

    private readonly Dictionary<string, Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>>>> _handlers = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<ulong, TaskCompletionSource<ReadOnlyMemory<byte>>> _pending = new();
    private readonly ConcurrentDictionary<ulong, CancellationTokenSource> _running = new();
    private readonly SemaphoreSlim _inFlight;
    private readonly CancellationTokenSource _closing = new();
    private readonly ILogger _logger;
    private Task _pump = Task.CompletedTask;
    private long _nextId;
    private int _started;
    private Exception? _closedError;

    /// <summary>
    /// Creates an RPC endpoint on <paramref name="channel"/>; the RPC endpoint owns the channel. Wrap the channel as soon as
    /// it is opened or accepted: until then it is a plain channel and closes if its receive buffer overflows.
    /// </summary>
    public RpcChannel(MuxChannel channel, RpcOptions? options = null, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(channel);
        Options = options ?? new RpcOptions();
        Options.Validate();
        Channel = channel;

        // The pump answers or refuses (Busy) every request at once and responses are bounded by the in-flight limit.
        channel.WaitWhenFull = true;
        _logger = logger ?? NullLogger.Instance;
        _inFlight = new SemaphoreSlim(Options.MaxInFlightRequests, Options.MaxInFlightRequests);
    }

    /// <summary>The underlying channel.</summary>
    public MuxChannel Channel { get; }

    /// <summary>The bounds.</summary>
    public RpcOptions Options { get; }

    /// <summary>Completes when the endpoint stops (channel closed, protocol violation or disposal).</summary>
    public Task Completion => _pump;

    /// <summary>Registers a raw handler. Must be called before <see cref="Start"/>.</summary>
    public void Register(string method, Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>>> handler)
    {
        ArgumentException.ThrowIfNullOrEmpty(method);
        ArgumentNullException.ThrowIfNull(handler);
        if (CompactEncoding.Utf8ByteCount(method) > Options.MaxMethodNameBytes)
        {
            throw new ArgumentException("The method name is too long.", nameof(method));
        }

        if (Volatile.Read(ref _started) != 0)
        {
            throw new InvalidOperationException("Handlers must be registered before Start.");
        }

        _handlers.Add(method, handler);
    }

    /// <summary>Registers a typed handler. Invalid request payloads get <see cref="RpcErrorCode.InvalidRequest"/>.</summary>
    public void Register<TRequest, TResponse>(
        string method,
        IMessageSerializer<TRequest> requestSerializer,
        IMessageSerializer<TResponse> responseSerializer,
        Func<TRequest, CancellationToken, ValueTask<TResponse>> handler)
    {
        ArgumentNullException.ThrowIfNull(requestSerializer);
        ArgumentNullException.ThrowIfNull(responseSerializer);
        ArgumentNullException.ThrowIfNull(handler);
        Register(method, async (payload, cancellationToken) =>
        {
            TRequest request;
            try
            {
                request = requestSerializer.Deserialize(payload);
            }
            catch (FormatException)
            {
                throw new RpcException((uint)RpcErrorCode.InvalidRequest, "Invalid request payload.");
            }

            var response = await handler(request, cancellationToken).ConfigureAwait(false);
            var buffer = new ArrayBufferWriter<byte>();
            responseSerializer.Serialize(response, buffer);
            return buffer.WrittenMemory;
        });
    }

    /// <summary>Starts receiving requests and responses.</summary>
    public void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) != 0)
        {
            throw new InvalidOperationException("The RPC channel was already started.");
        }

        _pump = Task.Run(PumpAsync);
    }

    /// <summary>Calls <paramref name="method"/> and returns the response payload.</summary>
    /// <exception cref="RpcException">The peer returned an error.</exception>
    /// <exception cref="MultiplexerException">The channel closed before the response; the request is not retried.</exception>
    /// <exception cref="OperationCanceledException">Canceled; a cancel message is sent to the peer.</exception>
    public async Task<ReadOnlyMemory<byte>> InvokeAsync(string method, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(method);
        if (CompactEncoding.Utf8ByteCount(method) > Options.MaxMethodNameBytes)
        {
            throw new ArgumentException("The method name is too long.", nameof(method));
        }

        if (Volatile.Read(ref _started) == 0)
        {
            throw new InvalidOperationException("Start must be called first.");
        }

        await _inFlight.WaitAsync(cancellationToken).ConfigureAwait(false);
        var id = (ulong)Interlocked.Increment(ref _nextId);
        var completion = new TaskCompletionSource<ReadOnlyMemory<byte>>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            _pending[id] = completion;
            if (Volatile.Read(ref _closedError) is { } closed)
            {
                throw closed;
            }

            var buffer = new byte[CompactEncoding.UintLength(id) + CompactEncoding.StringLength(method) + payload.Length];
            var offset = CompactEncoding.WriteUint(buffer, id);
            offset += CompactEncoding.WriteString(buffer.AsSpan(offset), method);
            payload.Span.CopyTo(buffer.AsSpan(offset));
            await Channel.SendAsync(RequestType, buffer, cancellationToken).ConfigureAwait(false);
            try
            {
                return await completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                if (_pending.TryRemove(id, out _))
                {
                    _ = SendQuietlyAsync(CancelType, EncodeId(id));
                }

                throw;
            }
        }
        finally
        {
            _pending.TryRemove(id, out _);
            _inFlight.Release();
        }
    }

    /// <summary>Calls a typed method.</summary>
    public async Task<TResponse> InvokeAsync<TRequest, TResponse>(
        string method,
        TRequest request,
        IMessageSerializer<TRequest> requestSerializer,
        IMessageSerializer<TResponse> responseSerializer,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(requestSerializer);
        ArgumentNullException.ThrowIfNull(responseSerializer);
        var buffer = new ArrayBufferWriter<byte>();
        requestSerializer.Serialize(request, buffer);
        var response = await InvokeAsync(method, buffer.WrittenMemory, cancellationToken).ConfigureAwait(false);
        try
        {
            return responseSerializer.Deserialize(response);
        }
        catch (FormatException ex)
        {
            throw new MultiplexerException(MultiplexerError.ProtocolViolation, "The peer sent an invalid response payload.", ex);
        }
    }

    /// <summary>Closes the channel, fails pending calls and cancels running handlers.</summary>
    public async ValueTask DisposeAsync()
    {
        Channel.Close();
        await _closing.CancelAsync().ConfigureAwait(false);
        await _pump.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Stop(new MultiplexerException(MultiplexerError.ChannelClosed, "The RPC channel was disposed."));
    }

    private static byte[] EncodeId(ulong id)
    {
        var buffer = new byte[CompactEncoding.UintLength(id)];
        CompactEncoding.WriteUint(buffer, id);
        return buffer;
    }

    private async Task PumpAsync()
    {
        Exception stopped = new MultiplexerException(MultiplexerError.ChannelClosed, "The RPC channel closed before the response arrived; the request was not retried.");
        try
        {
            await foreach (var message in Channel.ReadAllAsync(_closing.Token).ConfigureAwait(false))
            {
                Handle(message);
            }
        }
        catch (MultiplexerException ex) when (ex.Error == MultiplexerError.ProtocolViolation)
        {
            LogViolation(_logger, ex.Message);
            Channel.Close();
            stopped = ex;
        }
        catch (MultiplexerException ex)
        {
            stopped = new MultiplexerException(MultiplexerError.ChannelClosed, "The RPC channel failed before the response arrived; the request was not retried.", ex);
        }
        catch (OperationCanceledException) when (_closing.IsCancellationRequested)
        {
        }

        Stop(stopped);
    }

    private void Stop(Exception error)
    {
        Interlocked.CompareExchange(ref _closedError, error, null);
        foreach (var id in _pending.Keys)
        {
            if (_pending.TryRemove(id, out var pending))
            {
                pending.TrySetException(error);
            }
        }

        foreach (var id in _running.Keys)
        {
            if (_running.TryRemove(id, out var cts))
            {
                TryCancel(cts);
            }
        }
    }

    private void Handle(MuxMessage message)
    {
        var reader = new CompactEncoding.Reader(message.Payload);
        switch (message.Type)
        {
            case RequestType:
            {
                var id = reader.ReadUint();
                var method = reader.ReadString(Options.MaxMethodNameBytes);
                var payload = reader.ReadRest();
                if (_running.ContainsKey(id))
                {
                    throw new MultiplexerException(MultiplexerError.ProtocolViolation, "The peer reused an in-flight request id.");
                }

                if (!_handlers.TryGetValue(method, out var handler))
                {
                    _ = SendErrorAsync(id, (uint)RpcErrorCode.MethodNotFound, "Method not found.");
                }
                else if (_running.Count >= Options.MaxConcurrentHandlers)
                {
                    _ = SendErrorAsync(id, (uint)RpcErrorCode.Busy, "Too many concurrent requests.");
                }
                else
                {
                    var cts = CancellationTokenSource.CreateLinkedTokenSource(_closing.Token);
                    _running[id] = cts;
                    _ = RunHandlerAsync(id, handler, payload, cts);
                }

                break;
            }

            case ResponseType:
            {
                var id = reader.ReadUint();
                if (_pending.TryRemove(id, out var pending))
                {
                    pending.TrySetResult(reader.ReadRest());
                }

                break;
            }

            case ErrorType:
            {
                var id = reader.ReadUint();
                var code = reader.ReadUint();
                var text = reader.ReadString(Options.MaxErrorMessageBytes);
                if (!reader.End || code > uint.MaxValue)
                {
                    throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Malformed RPC error.");
                }

                if (_pending.TryRemove(id, out var pending))
                {
                    pending.TrySetException(new RpcException((uint)code, text, remote: true));
                }

                break;
            }

            case CancelType:
            {
                var id = reader.ReadUint();
                if (!reader.End)
                {
                    throw new MultiplexerException(MultiplexerError.ProtocolViolation, "Malformed RPC cancel.");
                }

                if (_running.TryGetValue(id, out var cts))
                {
                    TryCancel(cts);
                }

                break;
            }

            default:
                throw new MultiplexerException(MultiplexerError.ProtocolViolation, $"Unknown RPC message type {message.Type}.");
        }
    }

    private async Task RunHandlerAsync(
        ulong id,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>>> handler,
        ReadOnlyMemory<byte> payload,
        CancellationTokenSource cts)
    {
        await Task.Yield();
        try
        {
            var response = await handler(payload, cts.Token).ConfigureAwait(false);
            var buffer = new byte[CompactEncoding.UintLength(id) + response.Length];
            var offset = CompactEncoding.WriteUint(buffer, id);
            response.Span.CopyTo(buffer.AsSpan(offset));
            await SendQuietlyAsync(ResponseType, buffer).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            await SendErrorAsync(id, (uint)RpcErrorCode.Canceled, "Canceled.").ConfigureAwait(false);
        }
        catch (RpcException ex)
        {
            await SendErrorAsync(id, ex.Code, ex.Message).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // A handler failure must not stop the endpoint; details are logged, not sent.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogHandlerFailure(_logger, ex.GetType().Name);
            await SendErrorAsync(id, (uint)RpcErrorCode.Internal, "Internal error.").ConfigureAwait(false);
        }
        finally
        {
            _running.TryRemove(id, out _);
            cts.Dispose();
        }
    }

    private static void TryCancel(CancellationTokenSource cts)
    {
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The handler already finished.
        }
    }

    private Task SendErrorAsync(ulong id, uint code, string message)
    {
        message = Truncate(message, Options.MaxErrorMessageBytes);
        var buffer = new byte[CompactEncoding.UintLength(id) + CompactEncoding.UintLength(code) + CompactEncoding.StringLength(message)];
        var offset = CompactEncoding.WriteUint(buffer, id);
        offset += CompactEncoding.WriteUint(buffer.AsSpan(offset), code);
        CompactEncoding.WriteString(buffer.AsSpan(offset), message);
        return SendQuietlyAsync(ErrorType, buffer);
    }

    private static string Truncate(string value, int maxBytes)
    {
        if (CompactEncoding.Utf8ByteCount(value) <= maxBytes)
        {
            return value;
        }

        var length = Math.Min(value.Length, maxBytes);
        while (length > 0 && CompactEncoding.Utf8ByteCount(value[..length]) > maxBytes)
        {
            length--;
        }

        if (length > 0 && char.IsHighSurrogate(value[length - 1]))
        {
            length--;
        }

        return value[..length];
    }

    private async Task SendQuietlyAsync(uint type, byte[] payload)
    {
        try
        {
            await Channel.SendAsync(type, payload, CancellationToken.None).ConfigureAwait(false);
        }
        catch (MultiplexerException)
        {
            // The channel closed; pending calls fail through the pump.
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "RPC peer protocol violation: {Reason}")]
    private static partial void LogViolation(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "RPC handler failed with {ExceptionType}")]
    private static partial void LogHandlerFailure(ILogger logger, string exceptionType);
}
