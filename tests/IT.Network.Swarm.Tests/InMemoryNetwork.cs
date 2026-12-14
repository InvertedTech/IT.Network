using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using IT.Network.Abstractions;

namespace IT.Network.Swarm.Tests;

internal sealed class ManualClock(DateTimeOffset now) : TimeProvider
{
    private long _ticks = now.UtcTicks;

    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);

    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
}

/// <summary>
/// An in-process discovery network: a shared topic registry plus loopback TCP connections between transports. Nothing
/// is authenticated or encrypted here; the swarm's PQC handshake runs on top.
/// </summary>
internal sealed class InMemoryNetwork
{
    private readonly Lock _gate = new();
    private readonly Dictionary<DiscoveryTopic, HashSet<TransportAddress>> _announcements = [];
    private readonly ConcurrentDictionary<TransportAddress, InMemoryTransport> _listeners = new();
    private readonly ConcurrentDictionary<TransportAddress, int> _dials = new();
    private int _next;

    public InMemoryTransport CreateTransport() => new(this, new TransportAddress("mem", BitConverter.GetBytes(Interlocked.Increment(ref _next))));

    public int DialsTo(TransportAddress address) => _dials.GetValueOrDefault(address);

    /// <summary>Announces an address with no listener behind it.</summary>
    public void Announce(DiscoveryTopic topic, TransportAddress address)
    {
        lock (_gate)
        {
            if (!_announcements.TryGetValue(topic, out var set))
            {
                _announcements[topic] = set = [];
            }

            set.Add(address);
        }
    }

    public void Unannounce(DiscoveryTopic topic, TransportAddress address)
    {
        lock (_gate)
        {
            if (_announcements.TryGetValue(topic, out var set))
            {
                set.Remove(address);
            }
        }
    }

    public IReadOnlyList<TransportAddress> Lookup(DiscoveryTopic topic)
    {
        lock (_gate)
        {
            return _announcements.TryGetValue(topic, out var set) ? [.. set] : [];
        }
    }

    public void Listen(InMemoryTransport transport) => _listeners[transport.LocalAddress] = transport;

    public void Stop(InMemoryTransport transport) => _listeners.TryRemove(transport.LocalAddress, out _);

    public async Task<TransportConnection> ConnectAsync(InMemoryTransport from, TransportAddress to, CancellationToken cancellationToken)
    {
        _dials.AddOrUpdate(to, 1, (_, n) => n + 1);
        if (!_listeners.TryGetValue(to, out var target))
        {
            throw new IOException("Unreachable address " + to + ".");
        }

        var (client, server) = await CreatePairAsync(cancellationToken);
        target.Deliver(new TransportConnection(server, from.LocalAddress, null, false));
        return new TransportConnection(client, to, null, true);
    }

    public static async Task<(Stream Client, Stream Server)> CreatePairAsync(CancellationToken cancellationToken = default)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        var accept = listener.AcceptSocketAsync(cancellationToken);
        await client.ConnectAsync(listener.LocalEndpoint, cancellationToken);
        var server = await accept;
        server.NoDelay = true;
        return (new NetworkStream(client, ownsSocket: true), new NetworkStream(server, ownsSocket: true));
    }
}

internal sealed class InMemoryTransport(InMemoryNetwork network, TransportAddress local) : IPeerTransport
{
    private readonly Channel<TransportConnection> _inbound = Channel.CreateUnbounded<TransportConnection>();

    public string Name => "in-memory (unprotected)";

    public TransportAddress LocalAddress { get; } = local;

    public InMemoryNetwork Network => network;

    public Task StartListeningAsync(CancellationToken cancellationToken = default)
    {
        network.Listen(this);
        return Task.CompletedTask;
    }

    public ValueTask<TransportConnection> AcceptAsync(CancellationToken cancellationToken = default) => _inbound.Reader.ReadAsync(cancellationToken);

    public Task<TransportConnection> ConnectAsync(TransportAddress remote, CancellationToken cancellationToken = default) =>
        network.ConnectAsync(this, remote, cancellationToken);

    public Task AnnounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default)
    {
        network.Announce(topic, LocalAddress);
        return Task.CompletedTask;
    }

    public Task UnannounceAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default)
    {
        network.Unannounce(topic, LocalAddress);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<TransportAddress>> LookupAsync(DiscoveryTopic topic, CancellationToken cancellationToken = default) =>
        Task.FromResult(network.Lookup(topic));

    public void Deliver(TransportConnection connection)
    {
        if (!_inbound.Writer.TryWrite(connection))
        {
            _ = connection.DisposeAsync().AsTask();
        }
    }

    public async ValueTask DisposeAsync()
    {
        network.Stop(this);
        _inbound.Writer.TryComplete();
        while (_inbound.Reader.TryRead(out var pending))
        {
            await pending.DisposeAsync();
        }
    }
}

/// <summary>A raw-transport peer that does not speak the PQC protocol (like a legacy Hyperswarm app): it greets and echoes.</summary>
internal sealed class LegacyPeer : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;
    private int _accepted;

    public LegacyPeer(InMemoryNetwork network)
    {
        Transport = network.CreateTransport();
        _loop = RunAsync();
    }

    public InMemoryTransport Transport { get; }

    public int Accepted => Volatile.Read(ref _accepted);

    public static async Task GreetAndEchoAsync(Stream stream, CancellationToken cancellationToken)
    {
        await using (stream)
        {
            await stream.WriteAsync("legacy hello\n"u8.ToArray(), cancellationToken);
            var buffer = new byte[4096];
            int read;
            while ((read = await stream.ReadAsync(buffer, cancellationToken)) > 0)
            {
                await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await _loop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await Transport.DisposeAsync();
        _stop.Dispose();
    }

    private async Task RunAsync()
    {
        await Transport.StartListeningAsync();
        while (!_stop.IsCancellationRequested)
        {
            var connection = await Transport.AcceptAsync(_stop.Token);
            Interlocked.Increment(ref _accepted);
            _ = GreetAndEchoAsync(connection.Stream, _stop.Token).ContinueWith(_ => { }, TaskScheduler.Default);
        }
    }
}
