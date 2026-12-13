using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

using IT.HyperDHT;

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
/// connections. Everything reported comes from the real node; nothing is simulated. Private keys and session secrets
/// (seed, secret key, handshake hash) are never exposed through this type.
/// </summary>
internal sealed class RawNodeSession : IAsyncDisposable
{
    private readonly Lock _gate = new();
    private readonly List<PeerConnection> _connections = [];
    private HyperDhtNode? _node;
    private HyperDhtNode? _localBootstrapper;
    private HyperDhtKeyPair? _keyPair;
    private HyperDhtServer? _server;
    private CancellationTokenSource? _lifetime;

    /// <summary>Raised with a redacted, human-readable line. May be raised on any thread.</summary>
    public event Action<string>? Log;

    /// <summary>Raised when node, listener or connection state changes. May be raised on any thread.</summary>
    public event Action? Changed;

    public bool IsRunning => _node is not null;

    public bool IsListening => _server is not null;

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

    public async Task ListenAsync(CancellationToken cancellationToken)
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
        Log?.Invoke($"Listening as {PublicId}");
        Changed?.Invoke();
        _ = AcceptLoopAsync(_server, _lifetime!.Token);
    }

    public async Task StopListeningAsync()
    {
        var server = Interlocked.Exchange(ref _server, null);
        if (server is not null)
        {
            await server.DisposeAsync();
            Log?.Invoke("Stopped listening");
            Changed?.Invoke();
        }
    }

    public async Task<PeerConnection> ConnectAsync(string remotePublicKeyHex, CancellationToken cancellationToken)
    {
        var node = RequireNode();
        var remote = Convert.FromHexString(remotePublicKeyHex.Trim());
        if (remote.Length != HyperDhtKeyPair.PublicKeyLength)
        {
            throw new FormatException($"A public ID is {HyperDhtKeyPair.PublicKeyLength} bytes ({HyperDhtKeyPair.PublicKeyLength * 2} hex characters).");
        }

        Log?.Invoke($"Connecting to {Convert.ToHexStringLower(remote)}");
        var options = _keyPair is null ? null : new HyperDhtConnectOptions { KeyPair = _keyPair };
        var stream = await node.ConnectAsync(remote, options, cancellationToken);
        return Track(stream);
    }

    public static Task SendAsync(PeerConnection connection, string text, CancellationToken cancellationToken) =>
        connection.SendAsync(Encoding.UTF8.GetBytes(text), cancellationToken);

    public async Task StopAsync()
    {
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

    private async Task AcceptLoopAsync(HyperDhtServer server, CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                var stream = await server.AcceptAsync(cancellationToken);
                Track(stream);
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

    private PeerConnection Track(HyperDhtStream stream)
    {
        var connection = new PeerConnection(stream);
        lock (_gate)
        {
            _connections.Add(connection);
        }

        connection.Received += text => Log?.Invoke($"[{connection.ShortRemoteId}] received: {text}");
        connection.Closed += reason =>
        {
            lock (_gate)
            {
                _connections.Remove(connection);
            }

            Log?.Invoke($"[{connection.ShortRemoteId}] closed{(reason is null ? string.Empty : ": " + reason)}");
            Changed?.Invoke();
        };
        Log?.Invoke($"[{connection.ShortRemoteId}] {(stream.IsInitiator ? "outgoing" : "incoming")} connection from {connection.RemoteEndPoint}");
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

/// <summary>One raw HyperDHT stream with real byte counters. The handshake hash is deliberately not exposed.</summary>
internal sealed class PeerConnection : IAsyncDisposable
{
    private readonly HyperDhtStream _stream;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private long _bytesSent;
    private long _bytesReceived;
    private int _closed;

    public PeerConnection(HyperDhtStream stream)
    {
        _stream = stream;
        RemoteId = Convert.ToHexStringLower(stream.RemotePublicKey.Span);
        RemoteEndPoint = stream.RemoteEndPoint?.ToString() ?? "unavailable";
        Direction = stream.IsInitiator ? "outgoing" : "incoming";
    }

    public event Action<string>? Received;

    public event Action<string?>? Closed;

    public string RemoteId { get; }

    public string ShortRemoteId => RemoteId[..12];

    public string RemoteEndPoint { get; }

    public string Direction { get; }

    public long BytesSent => Interlocked.Read(ref _bytesSent);

    public long BytesReceived => Interlocked.Read(ref _bytesReceived);

    public override string ToString() => string.Create(CultureInfo.InvariantCulture,
        $"{Direction} {ShortRemoteId}… via {RemoteEndPoint} | sent {BytesSent} B, received {BytesReceived} B");

    public void Start(CancellationToken cancellationToken) => _ = ReadLoopAsync(cancellationToken);

    public async Task SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken);
        try
        {
            await _stream.WriteAsync(data, cancellationToken);
            Interlocked.Add(ref _bytesSent, data.Length);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync();
        RaiseClosed(null);
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        var buffer = new byte[16 * 1024];
        string? reason = null;
        try
        {
            int read;
            while ((read = await _stream.ReadAsync(buffer, cancellationToken)) > 0)
            {
                Interlocked.Add(ref _bytesReceived, read);
                Received?.Invoke(Describe(buffer.AsSpan(0, read)));
            }
        }
        catch (Exception ex) when (ex is IOException or HyperDhtException or ObjectDisposedException or OperationCanceledException)
        {
            reason = ex is OperationCanceledException or ObjectDisposedException ? null : ex.Message;
        }

        await _stream.DisposeAsync();
        RaiseClosed(reason);
    }

    // A raw stream has no message boundaries; each read chunk is shown as UTF-8 text, or hex if it is not valid UTF-8.
    private static string Describe(ReadOnlySpan<byte> chunk)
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
