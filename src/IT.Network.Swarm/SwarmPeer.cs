using IT.Identity;
using IT.Identity.Trust;
using IT.Network.Abstractions;
using IT.Network.Security;

namespace IT.Network.Swarm;

/// <summary>
/// An admitted swarm peer: an established PQC secure session with an authenticated identity. Read and write through
/// <see cref="Stream"/> or <see cref="Session"/> (one concurrent reader and one concurrent writer). The swarm learns that the connection ended
/// when a read returns end of stream or fails, a write fails, or the peer is disposed; it then removes the peer and
/// raises <see cref="PeerSwarm.PeerDisconnected"/> once.
/// </summary>
public sealed class SwarmPeer : IAsyncDisposable
{
    private readonly SecureSession _session;
    private readonly Action<SwarmPeer> _onClosed;
    private readonly HashSet<DiscoveryTopic> _topics = [];
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _closing;
    private int _announced;

    internal SwarmPeer(SecureSession session, TransportConnection connection, DateTimeOffset connectedAt, Action<SwarmPeer> onClosed)
    {
        _session = session;
        _onClosed = onClosed;
        RemoteAddress = connection.RemoteAddress;
        RemoteEndpoint = connection.RemoteEndpoint;
        ConnectedAt = connectedAt;
        Session = new PeerSession(this, session);
    }

    /// <summary>The authenticated peer ID.</summary>
    public PeerId PeerId => _session.Peer.PeerId;

    /// <summary>The authenticated peer.</summary>
    public AuthenticatedPeer Peer => _session.Peer;

    /// <summary>The trust decision made during the handshake.</summary>
    public PeerTrustResult Trust => _session.Trust;

    /// <summary>Negotiated session parameters.</summary>
    public SecureSessionParameters Parameters => _session.Parameters;

    /// <summary>True if this side initiated the connection.</summary>
    public bool IsInitiator => _session.IsInitiator;

    /// <summary>The remote transport address (unauthenticated routing information).</summary>
    public TransportAddress RemoteAddress { get; }

    /// <summary>The remote network endpoint key (IP address), or null if unknown.</summary>
    public string? RemoteEndpoint { get; }

    /// <summary>When the peer was admitted.</summary>
    public DateTimeOffset ConnectedAt { get; }

    /// <summary>The joined topics this connection was found through. Inbound connections start with none.</summary>
    public IReadOnlyCollection<DiscoveryTopic> Topics
    {
        get
        {
            lock (_topics)
            {
                return [.. _topics];
            }
        }
    }

    /// <summary>
    /// The secure session, for layering protocols that require one (for example a multiplexer). It is the same object as
    /// <see cref="Stream"/>. Either read and write the session directly or layer a multiplexer over it, never both: a
    /// multiplexer owns every byte of the session. The swarm still observes the end of the connection through it.
    /// </summary>
    public SecureSession Session { get; }

    /// <summary>The secure session stream; the same object as <see cref="Session"/>.</summary>
    public Stream Stream => Session;

    /// <summary>Completes when the connection has ended and the peer was removed from the swarm.</summary>
    public Task Completion => _closed.Task;

    /// <summary>True once the connection has ended.</summary>
    public bool IsClosed => Volatile.Read(ref _closing) != 0;

    /// <summary>Closes the secure session and removes the peer from the swarm.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0)
        {
            await _closed.Task.ConfigureAwait(false);
            return;
        }

        try
        {
            await _session.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or SecureSessionException)
        {
        }
        finally
        {
            _onClosed(this);
            _closed.TrySetResult();
        }
    }

    internal void AddTopic(DiscoveryTopic topic)
    {
        lock (_topics)
        {
            _topics.Add(topic);
        }
    }

    internal void RemoveTopic(DiscoveryTopic topic)
    {
        lock (_topics)
        {
            _topics.Remove(topic);
        }
    }

    internal bool WasAnnounced => Volatile.Read(ref _announced) != 0;

    internal void MarkAnnounced() => Volatile.Write(ref _announced, 1);

    private void OnTransportEnded() => _ = DisposeAsync().AsTask();

    /// <summary>Delegates to the secure session and reports the end of the connection.</summary>
    private sealed class PeerSession(SwarmPeer owner, SecureSession session)
        : SecureSession(session.Peer, session.Trust, session.Parameters, session.IsInitiator)
    {
        public override bool CanRead => session.CanRead;

        public override bool CanWrite => session.CanWrite;

        public override long KeyUpdatesSent => session.KeyUpdatesSent;

        public override long KeyUpdatesReceived => session.KeyUpdatesReceived;

        public override async ValueTask UpdateKeysAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                await session.UpdateKeysAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                owner.OnTransportEnded();
                throw;
            }
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                var read = await session.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0 && !buffer.IsEmpty)
                {
                    owner.OnTransportEnded();
                }

                return read;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                owner.OnTransportEnded();
                throw;
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                await session.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                owner.OnTransportEnded();
                throw;
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override Task FlushAsync(CancellationToken cancellationToken) => session.FlushAsync(cancellationToken);

        public override void Flush() => session.Flush();

        public override ValueTask DisposeAsync() => owner.DisposeAsync();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                owner.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }

            base.Dispose(disposing);
        }
    }
}
