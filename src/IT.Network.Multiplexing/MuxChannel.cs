using System.Runtime.CompilerServices;

namespace IT.Network.Multiplexing;

internal enum ChannelState
{
    /// <summary>Opened by the peer, waiting for this side to accept or reject it.</summary>
    Pending,

    /// <summary>Opened by this side, waiting for the peer's open.</summary>
    Opening,

    Open,
    Closed,
}

/// <summary>
/// A Protomux channel on a <see cref="Multiplexer"/>: an ordered, reliable message stream between two peers identified
/// by a protocol name and optional channel identifier. Messages carry a numeric type. Sends wait when the multiplexer's
/// send queue is full. Received messages are buffered up to <see cref="MultiplexerOptions.ChannelReceiveBufferBytes"/>
/// and <see cref="MultiplexerOptions.ChannelReceiveBufferMessages"/>; if the application does not keep up, the channel is
/// closed (<see cref="ChannelCloseReason.ReceiveBufferOverflow"/>) and the rest of the session keeps flowing. Use
/// <see cref="MuxStream"/> for flow-controlled byte streams.
/// </summary>
public sealed class MuxChannel : IAsyncDisposable
{
    private readonly TaskCompletionSource _opened = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<ChannelCloseReason> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private volatile bool _waitWhenFull;

    internal MuxChannel(Multiplexer multiplexer, string protocol, byte[]? id, ChannelState state)
    {
        Multiplexer = multiplexer;
        Protocol = protocol;
        IdBytes = id;
        State = state;
        Queue = new ReceiveQueue(multiplexer.Options.ChannelReceiveBufferBytes, multiplexer.Options.ChannelReceiveBufferMessages);
    }

    /// <summary>The multiplexer that owns the channel.</summary>
    public Multiplexer Multiplexer { get; }

    /// <summary>The protocol name.</summary>
    public string Protocol { get; }

    /// <summary>The channel identifier; empty if none.</summary>
    public ReadOnlyMemory<byte> Id => IdBytes;

    /// <summary>The handshake bytes this side sent with its open message.</summary>
    public ReadOnlyMemory<byte> LocalHandshake { get; internal set; }

    /// <summary>The handshake bytes the peer sent with its open message; empty until the channel is open.</summary>
    public ReadOnlyMemory<byte> RemoteHandshake { get; internal set; }

    /// <summary>True while both sides have opened the channel and it is not closed.</summary>
    public bool IsOpen => State == ChannelState.Open;

    /// <summary>Completes with the reason when the channel closes.</summary>
    public Task<ChannelCloseReason> Completion => _closed.Task;

    /// <summary>
    /// Largest payload for a message of type <paramref name="type"/> on this channel (the frame limit minus the channel and
    /// type prefixes).
    /// </summary>
    public int MaxPayloadBytes(uint type) =>
        Multiplexer.Options.MaxFrameBytes - CompactEncoding.UintLength((ulong)Math.Max(LocalId, 1)) - CompactEncoding.UintLength(type);

    internal byte[]? IdBytes { get; }

    internal ChannelState State { get; set; }

    internal int LocalId { get; set; }

    internal int RemoteId { get; set; }

    internal ReceiveQueue Queue { get; }

    /// <summary>
    /// True for stream and RPC channels: their pumps drain the queue eagerly and enforce credit or in-flight bounds, so a
    /// full queue pauses the read loop briefly instead of closing the channel.
    /// </summary>
    internal bool WaitWhenFull
    {
        get => _waitWhenFull;
        set => _waitWhenFull = value;
    }

    internal Task Opened => _opened.Task;

    /// <summary>
    /// Sends a message. It may be sent before the peer's open arrives; the peer buffers it. Completes when the message is
    /// queued for sending, not when the peer receives it.
    /// </summary>
    /// <exception cref="MultiplexerException">The channel or multiplexer is closed, or the message exceeds the frame limit.</exception>
    public ValueTask SendAsync(uint type, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) =>
        Multiplexer.SendMessageAsync(this, type, payload, cancellationToken);

    /// <summary>Receives the next message.</summary>
    /// <exception cref="MultiplexerException">
    /// The channel closed and every buffered message was received (<see cref="MultiplexerError.ChannelClosed"/>), or the
    /// multiplexer failed.
    /// </exception>
    public async ValueTask<MuxMessage> ReceiveAsync(CancellationToken cancellationToken = default) =>
        await Queue.DequeueAsync(cancellationToken).ConfigureAwait(false) ??
        throw new MultiplexerException(MultiplexerError.ChannelClosed, "The channel is closed.");

    /// <summary>Receives a buffered message without waiting.</summary>
    public bool TryReceive(out MuxMessage message) => Queue.TryDequeue(out message);

    /// <summary>Receives messages until the channel closes; a multiplexer failure is thrown.</summary>
    public async IAsyncEnumerable<MuxMessage> ReadAllAsync([EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (await Queue.DequeueAsync(cancellationToken).ConfigureAwait(false) is { } message)
        {
            yield return message;
        }
    }

    /// <summary>
    /// Closes the channel and sends a close message to the peer. Buffered received messages stay readable. Protomux close
    /// is one-way: messages the peer sent before it saw the close are discarded.
    /// </summary>
    public void Close() => Multiplexer.CloseChannel(this);

    /// <summary>Closes the channel.</summary>
    public ValueTask DisposeAsync()
    {
        Close();
        return ValueTask.CompletedTask;
    }

    // State changes happen under the multiplexer lock, together with the identifier tables; the Mark* methods complete
    // the tasks and queue outside it. Otherwise a concurrent Accept or Close could see a state its tables no longer match.
    internal void MarkOpen()
    {
        _opened.TrySetResult();
    }

    internal void MarkClosed(ChannelCloseReason reason, Exception? error)
    {
        State = ChannelState.Closed;
        Queue.Complete(error, discard: reason == ChannelCloseReason.Rejected);
        _opened.TrySetException(reason switch
        {
            ChannelCloseReason.Rejected => new MultiplexerException(MultiplexerError.ChannelRejected, $"The peer rejected the channel '{Protocol}'."),
            ChannelCloseReason.MultiplexerFailed => new MultiplexerException(MultiplexerError.MultiplexerClosed, "The multiplexer failed.", error),
            ChannelCloseReason.MultiplexerClosed => new MultiplexerException(MultiplexerError.MultiplexerClosed, "The multiplexer closed."),
            _ => new MultiplexerException(MultiplexerError.ChannelClosed, "The channel closed before it opened."),
        });
        _opened.Task.Exception?.Handle(static _ => true);
        _closed.TrySetResult(reason);
    }
}

/// <summary>A channel open request from the peer, waiting to be accepted or rejected.</summary>
public sealed class IncomingChannelRequest
{
    internal IncomingChannelRequest(MuxChannel channel) => Channel = channel;

    /// <summary>The protocol name.</summary>
    public string Protocol => Channel.Protocol;

    /// <summary>The channel identifier; empty if none.</summary>
    public ReadOnlyMemory<byte> Id => Channel.Id;

    /// <summary>The peer's open handshake.</summary>
    public ReadOnlyMemory<byte> RemoteHandshake => Channel.RemoteHandshake;

    internal MuxChannel Channel { get; }

    /// <summary>Accepts the request and opens the channel with <paramref name="handshake"/>.</summary>
    /// <exception cref="MultiplexerException">The request was already answered, closed by the peer, or a limit was exceeded.</exception>
    public MuxChannel Accept(ReadOnlyMemory<byte> handshake = default) => Channel.Multiplexer.Accept(Channel, handshake, waitWhenFull: false);

    internal MuxChannel Accept(ReadOnlyMemory<byte> handshake, bool waitWhenFull) => Channel.Multiplexer.Accept(Channel, handshake, waitWhenFull);

    /// <summary>Rejects the request. Does nothing if it was already answered.</summary>
    public void Reject() => Channel.Multiplexer.CloseChannel(Channel);
}

/// <summary>Receives channel open requests for one protocol. Disposing it rejects requests not yet accepted.</summary>
public sealed class ChannelListener : IDisposable
{
    private readonly System.Threading.Channels.Channel<IncomingChannelRequest> _requests =
        System.Threading.Channels.Channel.CreateUnbounded<IncomingChannelRequest>(new() { SingleWriter = true });

    private readonly Multiplexer _multiplexer;

    /// <summary>The multiplexer that owns the listener.</summary>
    public Multiplexer Multiplexer => _multiplexer;

    internal ChannelListener(Multiplexer multiplexer, string protocol)
    {
        _multiplexer = multiplexer;
        Protocol = protocol;
    }

    /// <summary>The protocol name.</summary>
    public string Protocol { get; }

    /// <summary>Waits for the next open request that is still pending.</summary>
    /// <exception cref="MultiplexerException">The listener or multiplexer closed.</exception>
    public async ValueTask<IncomingChannelRequest> AcceptRequestAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            while (true)
            {
                var request = await _requests.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                if (request.Channel.State == ChannelState.Pending)
                {
                    return request;
                }
            }
        }
        catch (System.Threading.Channels.ChannelClosedException ex)
        {
            throw new MultiplexerException(MultiplexerError.MultiplexerClosed, "The listener is closed.", ex);
        }
    }

    /// <summary>Waits for the next open request and accepts it with <paramref name="handshake"/>.</summary>
    public async ValueTask<MuxChannel> AcceptAsync(ReadOnlyMemory<byte> handshake = default, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            var request = await AcceptRequestAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return request.Accept(handshake);
            }
            catch (MultiplexerException ex) when (ex.Error == MultiplexerError.ChannelClosed)
            {
                // The peer closed it before it was accepted; wait for the next one.
            }
        }
    }

    /// <summary>Stops listening and rejects pending requests.</summary>
    public void Dispose() => _multiplexer.RemoveListener(this);

    internal void Enqueue(IncomingChannelRequest request) => _requests.Writer.TryWrite(request);

    internal void Complete()
    {
        _requests.Writer.TryComplete();
        while (_requests.Reader.TryRead(out var request))
        {
            request.Reject();
        }
    }
}
