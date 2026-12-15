namespace IT.Network.Multiplexing;

/// <summary>A message received on a channel.</summary>
/// <param name="Type">The Protomux message type (index of the message in the channel's protocol).</param>
/// <param name="Payload">The message payload; it stays valid after the message is dequeued.</param>
public readonly record struct MuxMessage(uint Type, ReadOnlyMemory<byte> Payload);

/// <summary>Why a channel closed.</summary>
public enum ChannelCloseReason
{
    /// <summary>This side closed the channel.</summary>
    Local,

    /// <summary>The peer closed the channel.</summary>
    Remote,

    /// <summary>The open request was rejected (by the peer, or by this side for an incoming request).</summary>
    Rejected,

    /// <summary>The multiplexer closed, or the peer ended the session.</summary>
    MultiplexerClosed,

    /// <summary>The multiplexer failed (protocol violation, limit or session failure).</summary>
    MultiplexerFailed,

    /// <summary>
    /// The application did not read the channel and its receive buffer overflowed; this side closed the channel. Buffered
    /// messages stay readable, then receiving fails with <see cref="MultiplexerError.LimitExceeded"/>.
    /// </summary>
    ReceiveBufferOverflow,
}

/// <summary>
/// A bounded receive queue. For plain channels the multiplexer uses <see cref="TryEnqueue"/> and closes the channel when
/// it is full; stream and RPC channels, whose pumps drain eagerly and enforce their own bounds, use
/// <see cref="EnqueueAsync"/>, which waits for space. One message is always accepted into an empty queue.
/// </summary>
internal sealed class ReceiveQueue(int maxBytes, int maxMessages)
{
    private readonly Lock _gate = new();
    private readonly Queue<MuxMessage> _messages = new();
    private long _bytes;
    private bool _completed;
    private Exception? _error;
    private TaskCompletionSource? _dataWaiter;
    private TaskCompletionSource? _spaceWaiter;

    /// <summary>Adds the message if it fits; returns false if the queue is full. Messages for a completed queue are dropped.</summary>
    public bool TryEnqueue(MuxMessage message)
    {
        lock (_gate)
        {
            if (_completed)
            {
                return true;
            }

            if (_messages.Count == 0 || (_messages.Count < maxMessages && _bytes + message.Payload.Length <= maxBytes))
            {
                _messages.Enqueue(message);
                _bytes += message.Payload.Length;
                Signal(ref _dataWaiter);
                return true;
            }

            return false;
        }
    }

    public async ValueTask EnqueueAsync(MuxMessage message, CancellationToken cancellationToken)
    {
        while (true)
        {
            Task wait;
            lock (_gate)
            {
                if (_completed)
                {
                    return;
                }

                if (_messages.Count == 0 || (_messages.Count < maxMessages && _bytes + message.Payload.Length <= maxBytes))
                {
                    _messages.Enqueue(message);
                    _bytes += message.Payload.Length;
                    Signal(ref _dataWaiter);
                    return;
                }

                _spaceWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = _spaceWaiter.Task;
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public bool TryDequeue(out MuxMessage message)
    {
        lock (_gate)
        {
            return TryDequeueLocked(out message);
        }
    }

    /// <summary>Returns the next message, or null once completed and drained; throws the completion error if any.</summary>
    public async ValueTask<MuxMessage?> DequeueAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Task wait;
            lock (_gate)
            {
                if (TryDequeueLocked(out var message))
                {
                    return message;
                }

                if (_completed)
                {
                    if (_error is not null)
                    {
                        throw _error is MultiplexerException mux
                            ? new MultiplexerException(mux.Error, mux.Message, mux)
                            : new MultiplexerException(MultiplexerError.MultiplexerClosed, _error.Message, _error);
                    }

                    return null;
                }

                _dataWaiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = _dataWaiter.Task;
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Stops accepting messages; queued messages stay readable unless <paramref name="discard"/> is set.</summary>
    public void Complete(Exception? error, bool discard)
    {
        lock (_gate)
        {
            if (!_completed)
            {
                _completed = true;
                _error = error;
            }

            if (discard)
            {
                _messages.Clear();
                _bytes = 0;
            }

            Signal(ref _dataWaiter);
            Signal(ref _spaceWaiter);
        }
    }

    private bool TryDequeueLocked(out MuxMessage message)
    {
        if (_messages.TryDequeue(out message))
        {
            _bytes -= message.Payload.Length;
            Signal(ref _spaceWaiter);
            return true;
        }

        return false;
    }

    private static void Signal(ref TaskCompletionSource? waiter)
    {
        waiter?.TrySetResult();
        waiter = null;
    }
}
