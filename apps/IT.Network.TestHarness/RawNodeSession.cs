using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

using IT.HyperDHT;
using IT.Identity;
using IT.Network.Security;
using IT.Network.Security.Tls;

namespace IT.Network.TestHarness;

/// <summary>Network choices offered by the harness.</summary>
internal enum HarnessNetwork
{
    /// <summary>Hosts an in-process bootstrapper on 127.0.0.1 and joins it; nothing leaves the machine.</summary>
    Local,

    /// <summary>Joins a private network through user-supplied bootstrap nodes only.</summary>
    Private,

    /// <summary>Joins the public Holepunch DHT.</summary>
    Public,
}

/// <summary>
/// UI-independent harness logic for one raw HyperDHT node: lifecycle, the local key pair, a listener and peer
/// connections. Connections are either raw classical HyperDHT streams or post-quantum secure sessions run over them;
/// a secure listener never hands out raw streams. Everything reported comes from the real node; nothing is simulated.
/// Private keys and session secrets (seed, secret key, handshake hash, traffic keys) are never exposed through this type.
/// </summary>
internal sealed class RawNodeSession : IAsyncDisposable
{
    private readonly Lock _gate = new();
    private readonly List<PeerConnection> _connections = [];
    private readonly TlsSecureSessionProvider _secureProvider = new();
    private HyperDhtNode? _node;
    private HyperDhtNode? _localBootstrapper;
    private HyperDhtKeyPair? _keyPair;
    private HyperDhtServer? _server;
    private IdentityKey? _listenIdentity;
    private CancellationTokenSource? _listenLifetime;
    private readonly List<Task> _pendingHandshakes = [];
    private CancellationTokenSource? _lifetime;

    /// <summary>Raised with a redacted, human-readable line. May be raised on any thread.</summary>
    public event Action<string>? Log;

    /// <summary>Raised when node, listener or connection state changes. May be raised on any thread.</summary>
    public event Action? Changed;

    /// <summary>Raised (and awaited) before the node is stopped, so components built on it shut down first.</summary>
    public event Func<Task>? Stopping;

    public bool IsRunning => _node is not null;

    /// <summary>The running node, for components layered on it (the swarm).</summary>
    public HyperDhtNode? Node => _node;

    public bool IsListening => _server is not null;

    /// <summary>True if the listener only accepts post-quantum secure sessions.</summary>
    public bool IsSecureListening => _server is not null && _listenIdentity is not null;

    /// <summary>The secure-session provider name, for display.</summary>
    public string SecureProviderName => _secureProvider.Name;

    public IPEndPoint? LocalBootstrapEndPoint { get; private set; }

    /// <summary>The public key of the local key pair as lowercase hex, or null if none exists.</summary>
    public string? PublicId => _keyPair is null ? null : Convert.ToHexStringLower(_keyPair.PublicKey.Span);

    public IReadOnlyList<PeerConnection> Connections
    {
        get
        {
            lock (_gate)
            {
                return [.. _connections];
            }
        }
    }

    /// <summary>Parses "host:port" IPv4 entries separated by commas, semicolons, spaces or new lines.</summary>
    public static IReadOnlyList<IPEndPoint> ParseBootstrap(string text)
    {
        var result = new List<IPEndPoint>();
        foreach (var entry in text.Split([',', ';', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (!IPEndPoint.TryParse(entry, out var endPoint)
                || endPoint.AddressFamily != AddressFamily.InterNetwork
                || endPoint.Port == 0
                || entry.Count(c => c == '.') != 3)
            {
                throw new FormatException($"'{entry}' is not an IPv4 host:port bootstrap node.");
            }

            result.Add(endPoint);
        }

        return result;
    }

    public void GenerateKey()
    {
        ReplaceKey(HyperDhtKeyPair.Generate());
        Log?.Invoke($"Generated key pair; public ID {PublicId}");
    }

    /// <summary>Imports a key pair from a 32-byte seed in hex. The seed is wiped after use and never logged.</summary>
    public void ImportSeed(string seedHex)
    {
        var trimmed = seedHex.Trim();
        if (trimmed.Length != HyperDhtKeyPair.SeedLength * 2)
        {
            throw new FormatException($"A seed is {HyperDhtKeyPair.SeedLength} bytes ({HyperDhtKeyPair.SeedLength * 2} hex characters).");
        }

        var seed = Convert.FromHexString(trimmed);
        try
        {
            ReplaceKey(HyperDhtKeyPair.FromSeed(seed));
        }
        finally
        {
            Array.Clear(seed);
        }

        Log?.Invoke($"Imported key pair; public ID {PublicId}");
    }

    public async Task StartAsync(HarnessNetwork network, string bootstrapText, ushort localBootstrapPort, CancellationToken cancellationToken)
    {
        if (_node is not null)
        {
            throw new InvalidOperationException("The node is already running.");
        }

        var options = new HyperDhtNodeOptions();
        switch (network)
        {
            case HarnessNetwork.Local:
                var endPoint = new IPEndPoint(IPAddress.Loopback, localBootstrapPort);
                _localBootstrapper = await HyperDhtNode.CreateBootstrapperAsync(endPoint, cancellationToken: cancellationToken);
                LocalBootstrapEndPoint = endPoint;
                Log?.Invoke($"Local bootstrapper listening on {endPoint}");
                options.BindAddress = IPAddress.Loopback;
                options.BootstrapNodes.Add(endPoint);
                break;
            case HarnessNetwork.Private:
                var nodes = ParseBootstrap(bootstrapText);
                foreach (var node in nodes)
                {
                    options.BootstrapNodes.Add(node);
                }

                if (nodes.Count == 0)
                {
                    Log?.Invoke("No bootstrap nodes: the node is isolated");
                }
                else if (nodes.All(n => IPAddress.IsLoopback(n.Address)))
                {
                    // A loopback-only network stays on loopback, like the Local option.
                    options.BindAddress = IPAddress.Loopback;
                }

                break;
            case HarnessNetwork.Public:
                options.Network = HyperDhtNetwork.Public;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(network));
        }

        try
        {
            _node = await HyperDhtNode.CreateAsync(options, cancellationToken: cancellationToken);
        }
        catch
        {
            await DisposeLocalBootstrapperAsync();
            throw;
        }

        _lifetime = new CancellationTokenSource();
        _node.Bootstrapped += (_, _) => { Log?.Invoke("Event: bootstrapped"); Changed?.Invoke(); };
        _node.NetworkChanged += (_, _) => { Log?.Invoke("Event: network changed"); Changed?.Invoke(); };
        _node.NetworkUpdated += (_, _) => Changed?.Invoke();
        _node.BecamePersistent += (_, _) => { Log?.Invoke("Event: became persistent"); Changed?.Invoke(); };
        Log?.Invoke($"Node started on the {network} network");
        Changed?.Invoke();
    }

    public Task<HyperDhtNodeState> GetStateAsync(CancellationToken cancellationToken) =>
        RequireNode().GetStateAsync(cancellationToken);

    public Task ListenAsync(CancellationToken cancellationToken) => ListenAsync(null, cancellationToken);

    /// <summary>
    /// Listens on the HyperDHT key pair. With <paramref name="secureIdentity"/>, which this method takes ownership of,
    /// every accepted stream must complete a post-quantum secure-session handshake; raw streams are never exposed.
    /// </summary>
    public async Task ListenAsync(IdentityKey? secureIdentity, CancellationToken cancellationToken)
    {
        try
        {
            var node = RequireNode();
            if (_keyPair is null)
            {
                throw new InvalidOperationException("Generate or import a key pair first.");
            }

            if (_server is not null)
            {
                throw new InvalidOperationException("Already listening.");
            }

            _server = await node.ListenAsync(_keyPair, cancellationToken: cancellationToken);
        }
        catch
        {
            secureIdentity?.Dispose();
            throw;
        }

        _listenIdentity = secureIdentity;
        _listenLifetime = CancellationTokenSource.CreateLinkedTokenSource(_lifetime!.Token);
        Log?.Invoke(secureIdentity is null
            ? $"Listening as {PublicId} (raw classical streams)"
            : $"Listening as {PublicId} (post-quantum secure sessions only, as {secureIdentity.PeerId})");
        Changed?.Invoke();
        _ = AcceptLoopAsync(_server, secureIdentity, _listenLifetime.Token);
    }

    public async Task StopListeningAsync()
    {
        var server = Interlocked.Exchange(ref _server, null);
        if (server is not null)
        {
            // Stop in-flight secure handshakes before the listener identity they use is disposed.
            var listenLifetime = Interlocked.Exchange(ref _listenLifetime, null);
            if (listenLifetime is not null)
            {
                await listenLifetime.CancelAsync();
            }

            await server.DisposeAsync();
            Task[] pending;
            lock (_gate)
            {
                pending = [.. _pendingHandshakes];
            }

            await Task.WhenAll(pending);
            Interlocked.Exchange(ref _listenIdentity, null)?.Dispose();
            listenLifetime?.Dispose();
            Log?.Invoke("Stopped listening");
            Changed?.Invoke();
        }
    }

    public async Task<PeerConnection> ConnectAsync(string remotePublicKeyHex, CancellationToken cancellationToken) =>
        Track(await ConnectRawAsync(remotePublicKeyHex, cancellationToken), null, null);

    /// <summary>
    /// Connects over HyperDHT, then runs the post-quantum secure-session handshake and authenticates the remote peer as
    /// <paramref name="expectedPeerId"/>. Takes ownership of <paramref name="localIdentity"/>.
    /// </summary>
    public async Task<PeerConnection> ConnectSecureAsync(string remotePublicKeyHex, string expectedPeerId, IdentityKey localIdentity, CancellationToken cancellationToken)
    {
        SecureSession session;
        HyperDhtStream stream;
        try
        {
            var expected = PeerId.Parse(expectedPeerId.Trim());
            stream = await ConnectRawAsync(remotePublicKeyHex, cancellationToken);
            Log?.Invoke($"Running post-quantum secure handshake, expecting {expected}");
            var options = new SecureSessionOptions { RemoteEndpoint = EndpointKey(stream) };
            session = await _secureProvider.ConnectAsync(stream, localIdentity, expected, options, cancellationToken);
        }
        catch
        {
            localIdentity.Dispose();
            throw;
        }

        return Track(stream, session, localIdentity);
    }

    private async Task<HyperDhtStream> ConnectRawAsync(string remotePublicKeyHex, CancellationToken cancellationToken)
    {
        var node = RequireNode();
        var remote = Convert.FromHexString(remotePublicKeyHex.Trim());
        if (remote.Length != HyperDhtKeyPair.PublicKeyLength)
        {
            throw new FormatException($"A public ID is {HyperDhtKeyPair.PublicKeyLength} bytes ({HyperDhtKeyPair.PublicKeyLength * 2} hex characters).");
        }

        Log?.Invoke($"Connecting to {Convert.ToHexStringLower(remote)}");
        var options = _keyPair is null ? null : new HyperDhtConnectOptions { KeyPair = _keyPair };
        return await node.ConnectAsync(remote, options, cancellationToken);
    }

    public static Task SendAsync(PeerConnection connection, string text, CancellationToken cancellationToken) =>
        connection.SendAsync(Encoding.UTF8.GetBytes(text), cancellationToken);

    public async Task StopAsync()
    {
        if (Stopping is { } stopping)
        {
            foreach (var dependent in stopping.GetInvocationList().Cast<Func<Task>>())
            {
                await dependent();
            }
        }

        var lifetime = Interlocked.Exchange(ref _lifetime, null);
        if (lifetime is not null)
        {
            await lifetime.CancelAsync();
        }

        await StopListeningAsync();
        foreach (var connection in Connections)
        {
            await connection.DisposeAsync();
        }

        var node = Interlocked.Exchange(ref _node, null);
        if (node is not null)
        {
            await node.DisposeAsync();
            Log?.Invoke("Node stopped");
        }

        await DisposeLocalBootstrapperAsync();
        lifetime?.Dispose();
        Changed?.Invoke();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        _keyPair?.Dispose();
        _keyPair = null;
    }

    private async Task AcceptLoopAsync(HyperDhtServer server, IdentityKey? secureIdentity, CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                var stream = await server.AcceptAsync(cancellationToken);
                if (secureIdentity is null)
                {
                    Track(stream, null, null);
                }
                else
                {
                    var handshake = AcceptSecureAsync(stream, secureIdentity, cancellationToken);
                    lock (_gate)
                    {
                        _pendingHandshakes.Add(handshake);
                    }

                    _ = handshake.ContinueWith(
                        t =>
                        {
                            lock (_gate)
                            {
                                _pendingHandshakes.Remove(t);
                            }
                        },
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or HyperDhtException)
        {
            if (ex is HyperDhtException && !cancellationToken.IsCancellationRequested)
            {
                Log?.Invoke($"Accept failed: {ex.Message}");
            }
        }
    }

    // The handshake runs off the accept loop; the provider disposes the stream if the handshake fails or is refused.
    private async Task AcceptSecureAsync(HyperDhtStream stream, IdentityKey identity, CancellationToken cancellationToken)
    {
        var remote = Convert.ToHexStringLower(stream.RemotePublicKey.Span)[..12];
        try
        {
            Log?.Invoke($"[{remote}] incoming stream; running post-quantum secure handshake");
            var options = new SecureSessionOptions { RemoteEndpoint = EndpointKey(stream) };
            var session = await _secureProvider.AcceptAsync(stream, identity, options, cancellationToken);
            if (cancellationToken.IsCancellationRequested)
            {
                await session.DisposeAsync();
                return;
            }

            Track(stream, session, null);
        }
        catch (Exception ex) when (ex is IOException or HyperDhtException or ObjectDisposedException or OperationCanceledException
                                       or InvalidOperationException or System.Security.Cryptography.CryptographicException)
        {
            await stream.DisposeAsync();
            if (!cancellationToken.IsCancellationRequested)
            {
                Log?.Invoke($"[{remote}] secure handshake failed: {Describe(ex)}");
            }
        }
    }

    // Rate-limit key: the remote IP address without the port, which a remote node could otherwise vary per attempt.
    private static string? EndpointKey(HyperDhtStream stream) => stream.RemoteEndPoint?.Address is { } address
        ? (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString()
        : null;

    private static string Describe(Exception ex) => ex is SecureSessionException secure ? $"{secure.Error}: {secure.Message}" : ex.Message;

    private PeerConnection Track(HyperDhtStream stream, SecureSession? session, IdentityKey? ownedIdentity)
    {
        var connection = new PeerConnection(stream, session, ownedIdentity);
        lock (_gate)
        {
            _connections.Add(connection);
        }

        connection.Received += text => Log?.Invoke($"[{connection.ShortRemoteId}] received: {text}");
        connection.KeysUpdated += text => Log?.Invoke($"[{connection.ShortRemoteId}] rekey: {text}");
        connection.Closed += reason =>
        {
            lock (_gate)
            {
                _connections.Remove(connection);
            }

            Log?.Invoke($"[{connection.ShortRemoteId}] closed{(reason is null ? string.Empty : ": " + reason)}");
            Changed?.Invoke();
        };
        Log?.Invoke($"[{connection.ShortRemoteId}] {connection.Direction} connection from {connection.RemoteEndPoint}: {connection.Security}");
        connection.Start(_lifetime?.Token ?? CancellationToken.None);
        Changed?.Invoke();
        return connection;
    }

    private void ReplaceKey(HyperDhtKeyPair keyPair)
    {
        if (_server is not null)
        {
            keyPair.Dispose();
            throw new InvalidOperationException("Stop listening before changing the key pair.");
        }

        var old = Interlocked.Exchange(ref _keyPair, keyPair);
        old?.Dispose();
        Changed?.Invoke();
    }

    private HyperDhtNode RequireNode() => _node ?? throw new InvalidOperationException("Start the node first.");

    private async Task DisposeLocalBootstrapperAsync()
    {
        var bootstrapper = Interlocked.Exchange(ref _localBootstrapper, null);
        LocalBootstrapEndPoint = null;
        if (bootstrapper is not null)
        {
            await bootstrapper.DisposeAsync();
        }
    }
}

/// <summary>
/// One peer connection with real byte counters: either a raw classical HyperDHT stream or a post-quantum secure session
/// over one. The HyperDHT handshake hash and secure-session traffic secrets are deliberately not exposed.
/// </summary>
internal sealed class PeerConnection : IAsyncDisposable
{
    private readonly HyperDhtStream _stream;
    private readonly SecureSession? _session;
    private readonly IdentityKey? _ownedIdentity;
    private readonly Stream _io;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private long _bytesSent;
    private long _bytesReceived;
    private long _reportedKeyUpdates;
    private int _closed;

    public PeerConnection(HyperDhtStream stream, SecureSession? session = null, IdentityKey? ownedIdentity = null)
    {
        _stream = stream;
        _session = session;
        _ownedIdentity = ownedIdentity;
        _io = (Stream?)session ?? stream;
        RemoteId = Convert.ToHexStringLower(stream.RemotePublicKey.Span);
        RemoteEndPoint = stream.RemoteEndPoint?.ToString() ?? "unavailable";
        Direction = stream.IsInitiator ? "outgoing" : "incoming";
    }

    public event Action<string>? Received;

    public event Action<string>? KeysUpdated;

    public event Action<string?>? Closed;

    /// <summary>The HyperDHT (classical Ed25519) public key of the remote node, as hex.</summary>
    public string RemoteId { get; }

    public string ShortRemoteId => RemoteId[..12];

    public string RemoteEndPoint { get; }

    public string Direction { get; }

    /// <summary>True for a post-quantum secure session; false for a raw classical stream.</summary>
    public bool IsSecure => _session is not null;

    /// <summary>The authenticated post-quantum peer ID, or null for a raw classical stream.</summary>
    public PeerId? SecurePeerId => _session?.Peer.Identity.PeerId;

    public long KeyUpdatesSent => _session?.KeyUpdatesSent ?? 0;

    public long KeyUpdatesReceived => _session?.KeyUpdatesReceived ?? 0;

    /// <summary>Application bytes written (plaintext for secure sessions).</summary>
    public long BytesSent => Interlocked.Read(ref _bytesSent);

    /// <summary>Application bytes read (plaintext for secure sessions).</summary>
    public long BytesReceived => Interlocked.Read(ref _bytesReceived);

    /// <summary>Negotiated security, from the live session; raw streams are labelled as classical, never as PQC.</summary>
    public string Security
    {
        get
        {
            if (_session is not { } s)
            {
                return "RAW CLASSICAL (HyperDHT Noise XX, Ed25519) - NOT post-quantum";
            }

            var p = s.Parameters;
            return string.Create(CultureInfo.InvariantCulture,
                $"PQC {p.ProtocolVersion} {p.KeyExchangeGroup}, {p.SignatureScheme}, {p.CipherSuite}, ALPN {p.ApplicationProtocol}, provider {p.ProviderName} | peer {s.Peer.Identity.PeerId} | trust {s.Trust.Level} ({s.Trust.Reason}) | delegation {(s.Peer.Delegation is null ? "none" : "present")} | key updates sent {s.KeyUpdatesSent}, received {s.KeyUpdatesReceived}");
        }
    }

    public override string ToString() => string.Create(CultureInfo.InvariantCulture,
        $"[{(IsSecure ? "PQC" : "RAW CLASSICAL")}] {Direction} {ShortRemoteId}… via {RemoteEndPoint} | sent {BytesSent} B, received {BytesReceived} B{(IsSecure ? $" | key updates {KeyUpdatesSent}/{KeyUpdatesReceived}" : string.Empty)}");

    public void Start(CancellationToken cancellationToken) => _ = ReadLoopAsync(cancellationToken);

    public async Task SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken);
        try
        {
            await _io.WriteAsync(data, cancellationToken);
            Interlocked.Add(ref _bytesSent, data.Length);
        }
        finally
        {
            _writeLock.Release();
        }

        ReportKeyUpdates();
    }

    /// <summary>Sends a symmetric key update now. Raw classical streams have no post-quantum keys to update.</summary>
    public async Task UpdateKeysAsync(CancellationToken cancellationToken)
    {
        var session = _session ?? throw new InvalidOperationException("Raw classical connections cannot be rekeyed; connect with a secure session.");
        await _writeLock.WaitAsync(cancellationToken);
        try
        {
            await session.UpdateKeysAsync(cancellationToken);
        }
        finally
        {
            _writeLock.Release();
        }

        ReportKeyUpdates();
    }

    public async ValueTask DisposeAsync()
    {
        await _io.DisposeAsync();
        await _stream.DisposeAsync();
        _ownedIdentity?.Dispose();
        RaiseClosed(null);
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        var buffer = new byte[16 * 1024];
        string? reason = null;
        try
        {
            int read;
            while ((read = await _io.ReadAsync(buffer, cancellationToken)) > 0)
            {
                Interlocked.Add(ref _bytesReceived, read);
                ReportKeyUpdates();
                Received?.Invoke(Describe(buffer.AsSpan(0, read)));
            }
        }
        catch (Exception ex) when (ex is IOException or HyperDhtException or ObjectDisposedException or OperationCanceledException)
        {
            reason = ex switch
            {
                OperationCanceledException or ObjectDisposedException => null,
                SecureSessionException secure => $"{secure.Error}: {secure.Message}",
                _ => ex.Message,
            };
        }

        await _io.DisposeAsync();
        await _stream.DisposeAsync();
        _ownedIdentity?.Dispose();
        RaiseClosed(reason);
    }

    // Reports key updates observed on the live session (both automatic policy rekeys and peer-requested ones).
    private void ReportKeyUpdates()
    {
        if (_session is not { } s)
        {
            return;
        }

        var sent = s.KeyUpdatesSent;
        var received = s.KeyUpdatesReceived;
        var total = sent + received;
        if (Interlocked.Exchange(ref _reportedKeyUpdates, total) != total)
        {
            KeysUpdated?.Invoke(string.Create(CultureInfo.InvariantCulture, $"symmetric key updates sent {sent}, received {received}"));
        }
    }

    // A raw stream has no message boundaries; each read chunk is shown as UTF-8 text, or hex if it is not valid UTF-8.
    internal static string Describe(ReadOnlySpan<byte> chunk)
    {
        try
        {
            return new UTF8Encoding(false, true).GetString(chunk);
        }
        catch (DecoderFallbackException)
        {
            return $"{chunk.Length} bytes (hex) {Convert.ToHexStringLower(chunk)}";
        }
    }

    private void RaiseClosed(string? reason)
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            Closed?.Invoke(reason);
        }
    }
}