using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

using IT.Identity;
using IT.Network.Multiplexing;
using IT.Network.Security;
using IT.Network.Security.Tls;

namespace IT.Network.Tests;

/// <summary>
/// A hostile relay between the peers: a managed TCP forwarder that records every byte and can flip or replay forwarded
/// data. It must learn no plaintext, and tampering must fail the transport without delivering altered bytes; the logical
/// session then recovers on another path byte-exact (docs/04-networking.md malicious-relay test).
/// </summary>
public sealed class MaliciousRelayTests : IAsyncDisposable
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);
    private static readonly byte[] Marker = Encoding.ASCII.GetBytes("IT.NETWORK-PLAINTEXT-MARKER-");

    private readonly TlsSecureSessionProvider _provider = new();
    private readonly IdentityKey _client = IdentityKey.Generate();
    private readonly IdentityKey _server = IdentityKey.Generate();
    private readonly ResumptionTicketStore _store = new();
    private readonly ResumableSessionListener _listener;
    private readonly TcpListener _serverSocket = new(IPAddress.Loopback, 0);
    private readonly ConcurrentQueue<ResumableSession> _accepted = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _acceptLoop;

    public MaliciousRelayTests()
    {
        _listener = new ResumableSessionListener(_store, new ResumableSessionOptions { RecoveryWindow = TimeSpan.FromSeconds(20) });
        _serverSocket.Start();
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public enum Attack
    {
        FlipBit,
        Replay,
    }

    [Theory]
    [InlineData(Attack.FlipBit)]
    [InlineData(Attack.Replay)]
    public async Task Relay_sees_only_ciphertext_and_tampering_never_delivers_altered_bytes(Attack attack)
    {
        await using var relay = new RecordingForwarder((IPEndPoint)_serverSocket.LocalEndpoint);
        var viaRelay = true;
        var transport = await ConnectAsync(relay.EndPoint, null);
        await using var client = await ResumableSession.ConnectAsync(transport, async (ticket, ct) =>
        {
            // After the attack the initiator recovers on an honest path straight to the responder.
            Assert.False(Volatile.Read(ref viaRelay));
            return await ConnectAsync((IPEndPoint)_serverSocket.LocalEndpoint, ticket);
        }, new ResumableSessionOptions { RecoveryWindow = TimeSpan.FromSeconds(20), InitialReconnectDelay = TimeSpan.FromMilliseconds(20) },
            cancellationToken: Ct).WaitAsync(Timeout, Ct);
        var server = await DequeueAsync();
        await using var _ = server;

        var before = MarkedPayload(256 * 1024);
        await client.WriteAsync(before, Ct);
        await server.WriteAsync(before, Ct);
        var received = new byte[before.Length];
        await server.ReadExactlyAsync(received, Ct).AsTask().WaitAsync(Timeout, Ct);
        Assert.Equal(before, received);
        await client.ReadExactlyAsync(received, Ct).AsTask().WaitAsync(Timeout, Ct);
        Assert.Equal(before, received);

        // The relay carried at least both payloads, yet no plaintext marker or identity appears in what it saw.
        var seen = relay.Recorded();
        Assert.True(seen.Length >= 2 * before.Length, $"relay saw {seen.Length} bytes");
        Assert.Equal(-1, seen.AsSpan().IndexOf(Marker));
        Assert.Equal(-1, seen.AsSpan().IndexOf(Encoding.ASCII.GetBytes(_client.PeerId.ToString())));

        Volatile.Write(ref viaRelay, false);
        relay.Arm(attack);
        var after = MarkedPayload(512 * 1024);
        var write = Task.Run(() => client.WriteAsync(after, Ct).AsTask(), Ct);
        var receivedAfter = new byte[after.Length];
        await server.ReadExactlyAsync(receivedAfter, Ct).AsTask().WaitAsync(Timeout, Ct);
        await write.WaitAsync(Timeout, Ct);

        // The altered transport failed and the session recovered elsewhere; only the original bytes were delivered.
        Assert.True(relay.Attacks >= 1);
        Assert.Equal(after, receivedAfter);
        Assert.True(client.Recoveries >= 1);
        Assert.Equal(ResumableSessionState.Connected, client.State);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _serverSocket.Stop();
        await _acceptLoop;
        await _listener.DisposeAsync();
        _client.Dispose();
        _server.Dispose();
        _stop.Dispose();
    }

    private static byte[] MarkedPayload(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i += Marker.Length)
        {
            Marker.AsSpan(0, Math.Min(Marker.Length, length - i)).CopyTo(data.AsSpan(i));
        }

        return data;
    }

    private async Task<SecureSession> ConnectAsync(IPEndPoint endPoint, ResumptionTicket? ticket)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await socket.ConnectAsync(endPoint, Ct);
        var stream = new NetworkStream(socket, ownsSocket: true);
        return ticket is { IsConsumed: false }
            ? await _provider.ResumeAsync(stream, _client, ticket, cancellationToken: Ct).WaitAsync(Timeout, Ct)
            : await _provider.ConnectAsync(stream, _client, _server.PeerId, cancellationToken: Ct).WaitAsync(Timeout, Ct);
    }

    private async Task<ResumableSession> DequeueAsync()
    {
        var deadline = DateTime.UtcNow + Timeout;
        ResumableSession? session;
        while (!_accepted.TryDequeue(out session))
        {
            Assert.True(DateTime.UtcNow < deadline, "No session accepted.");
            await Task.Delay(10, Ct);
        }

        return session;
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (true)
            {
                var socket = await _serverSocket.AcceptSocketAsync(_stop.Token);
                socket.NoDelay = true;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var options = new SecureSessionOptions { ResumptionTickets = _store };
                        var transport = await _provider.AcceptAsync(new NetworkStream(socket, ownsSocket: true), _server, options, _stop.Token);
                        if (await _listener.AcceptAsync(transport, _stop.Token) is { } session)
                        {
                            _accepted.Enqueue(session);
                        }
                    }
                    catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
                    {
                        // A tampered or aborted transport.
                    }
                });
            }
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
        {
        }
    }

    /// <summary>Forwards one TCP connection at a time to a target, recording everything and attacking on request.</summary>
    private sealed class RecordingForwarder : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly IPEndPoint _target;
        private readonly MemoryStream _recorded = new();
        private readonly List<Socket> _sockets = [];
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _loop;
        private Attack? _armed;
        private int _attacks;

        public RecordingForwarder(IPEndPoint target)
        {
            _target = target;
            _listener.Start();
            EndPoint = (IPEndPoint)_listener.LocalEndpoint;
            _loop = Task.Run(RunAsync);
        }

        public IPEndPoint EndPoint { get; }

        public int Attacks => Volatile.Read(ref _attacks);

        public void Arm(Attack attack)
        {
            lock (_recorded)
            {
                _armed = attack;
            }
        }

        public byte[] Recorded()
        {
            lock (_recorded)
            {
                return _recorded.ToArray();
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            lock (_sockets)
            {
                foreach (var s in _sockets)
                {
                    s.Dispose();
                }
            }

            await _loop;
            _stop.Dispose();
        }

        private async Task RunAsync()
        {
            try
            {
                while (true)
                {
                    var inbound = await _listener.AcceptSocketAsync(_stop.Token);
                    var outbound = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    await outbound.ConnectAsync(_target, _stop.Token);
                    lock (_sockets)
                    {
                        _sockets.Add(inbound);
                        _sockets.Add(outbound);
                    }

                    _ = PumpAsync(inbound, outbound, attack: true);
                    _ = PumpAsync(outbound, inbound, attack: false);
                }
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
            {
            }
        }

        private async Task PumpAsync(Socket from, Socket to, bool attack)
        {
            var buffer = new byte[16 * 1024];
            try
            {
                while (true)
                {
                    var n = await from.ReceiveAsync(buffer, SocketFlags.None, _stop.Token);
                    if (n == 0)
                    {
                        break;
                    }

                    Attack? armed;
                    lock (_recorded)
                    {
                        _recorded.Write(buffer, 0, n);
                        armed = attack ? _armed : null;
                        _armed = attack ? null : _armed;
                    }

                    if (armed == Attack.FlipBit)
                    {
                        buffer[n / 2] ^= 0x01;
                        Interlocked.Increment(ref _attacks);
                    }

                    await to.SendAsync(buffer.AsMemory(0, n), SocketFlags.None, _stop.Token);
                    if (armed == Attack.Replay)
                    {
                        await to.SendAsync(buffer.AsMemory(0, n), SocketFlags.None, _stop.Token);
                        Interlocked.Increment(ref _attacks);
                    }
                }
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
            {
            }
            finally
            {
                try
                {
                    to.Shutdown(SocketShutdown.Send);
                }
                catch (Exception e) when (e is ObjectDisposedException or SocketException)
                {
                }
            }
        }
    }
}
