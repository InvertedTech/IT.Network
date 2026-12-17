using System.Security.Cryptography;
using System.Text;
using IT.HyperDHT;
using IT.Identity;
using IT.Network.Multiplexing;
using IT.Network.Security;
using IT.Network.Security.Tls;

namespace IT.Network.Fuzz;

/// <summary>
/// One fuzz target: a parser or protocol endpoint fed untrusted bytes. <see cref="Run"/> returns normally for input the
/// code handles as documented (accepts, or rejects with its documented exception); anything else escapes and is a finding.
/// </summary>
internal sealed record FuzzTarget(string Name, string Description, Action<byte[]> Run, Func<IReadOnlyList<byte[]>> Seeds);

internal static class Targets
{
    // Upper bound for one input. Async targets that have not finished by then are hung, which is a finding.
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(10);

    private static readonly ProtocolDescriptor RpcProtocol = new("fuzz/rpc", 1, 3, ["a", "b"]);

    private static readonly KeyFileLimits KeyFileFuzzLimits = new()
    {
        MinIterations = 1,
        MinMemoryKiB = 8,
        MaxIterations = 2,
        MaxMemoryKiB = 256,
        MaxParallelism = 2,
        MaxPayloadSize = 4096,
    };

    private static readonly byte[] KeyFilePassphrase = "fuzz passphrase"u8.ToArray();

    // Admission limits are raised so that thousands of handshakes per second are fuzzed rather than rate limited.
    private static readonly Lazy<TlsSecureSessionProvider> Tls = new(() => new TlsSecureSessionProvider(new HandshakeLimits
    {
        MaxInboundHandshakesPerSecond = int.MaxValue,
        MaxEndpointHandshakesPerMinute = int.MaxValue,
        EndpointFailuresBeforeBlock = int.MaxValue,
    }));

    private static readonly SecureSessionOptions TlsOptions = new() { HandshakeTimeout = TimeSpan.FromSeconds(5) };

    private static readonly Lazy<IdentityKey> TlsIdentity = new(() => IdentityKey.Generate());

    public static IReadOnlyList<FuzzTarget> All { get; } =
    [
        new("mux", "Protomux framing, control messages, channels, streams and RPC behind a multiplexer", Mux, Seeds.Mux),
        new("negotiation", "Protocol version and extension negotiation handshakes", Negotiation, Seeds.Negotiation),
        new("muxstream-handshake", "MuxStream open handshakes", MuxStreamHandshake, Seeds.MuxStreamHandshake),
        new("identity", "Contact records, device delegations and revocations", Identity, Seeds.Identity),
        new("peerid", "Peer ID text and recovery phrases", PeerIdText, Seeds.PeerIdText),
        new("keyfile", "Encrypted key files", KeyFile, Seeds.KeyFile),
        new("dht", "HyperDHT find_peer and lookup reply values", Dht, Seeds.Dht),
        new("tls-server", "TLS handshake, server side (inbound bytes from an untrusted client)", data => TlsHandshake(data, server: true), () => Seeds.Tls(server: true)),
        new("tls-client", "TLS handshake, client side (inbound bytes from an untrusted server)", data => TlsHandshake(data, server: false), () => Seeds.Tls(server: false)),
    ];

    internal static ProtocolDescriptor RpcDescriptor => RpcProtocol;

    internal static KeyFileLimits KeyFileLimits => KeyFileFuzzLimits;

    internal static ReadOnlySpan<byte> Passphrase => KeyFilePassphrase;

    internal static TlsSecureSessionProvider TlsProvider => Tls.Value;

    internal static SecureSessionOptions TlsSessionOptions => TlsOptions;

    internal static IdentityKey TlsKey => TlsIdentity.Value;

    public static FuzzTarget? Find(string name) => All.FirstOrDefault(t => string.Equals(t.Name, name, StringComparison.Ordinal));

    private static void Mux(byte[] data) => Bounded(MuxAsync(data), "multiplexer");

    private static async Task MuxAsync(byte[] data)
    {
        var options = new MultiplexerOptions { CloseTimeout = TimeSpan.FromMilliseconds(100) };
        var mux = new Multiplexer(new FuzzInputStream(data), options, logger: null, ownsStream: true);
        var plain = mux.Listen("fuzz/plain");
        var streams = mux.Listen("fuzz/stream");
        var rpc = mux.ListenProtocol(RpcProtocol);
        Task[] servers = [ServePlainAsync(plain), ServeStreamsAsync(streams), ServeRpcAsync(rpc)];
        mux.Start();

        try
        {
            await mux.Completion;
        }
        catch (MultiplexerException)
        {
            // A protocol violation or limit: the documented way to reject the input.
        }

        await mux.DisposeAsync();
        await Task.WhenAll(servers);
    }

    private static async Task ServePlainAsync(ChannelListener listener)
    {
        var channels = new List<Task>();
        try
        {
            while (true)
            {
                var channel = await listener.AcceptAsync();
                channels.Add(Tolerate(async () =>
                {
                    await using (channel)
                    {
                        await foreach (var message in channel.ReadAllAsync())
                        {
                            await channel.SendAsync(message.Type, message.Payload);
                        }
                    }
                }));
            }
        }
        catch (Exception ex) when (IsClosed(ex))
        {
        }

        await Task.WhenAll(channels);
    }

    private static async Task ServeStreamsAsync(ChannelListener listener)
    {
        var streams = new List<Task>();
        try
        {
            while (true)
            {
                var stream = await MuxStream.AcceptAsync(listener);
                streams.Add(Tolerate(async () =>
                {
                    await using (stream)
                    {
                        var buffer = new byte[4096];
                        while (await stream.ReadAsync(buffer) > 0)
                        {
                        }

                        await stream.CompleteWritesAsync();
                    }
                }));
            }
        }
        catch (Exception ex) when (IsClosed(ex))
        {
        }

        await Task.WhenAll(streams);
    }

    private static async Task ServeRpcAsync(ProtocolListener listener)
    {
        var endpoints = new List<Task>();
        try
        {
            while (true)
            {
                var protocol = await listener.AcceptAsync();
                var endpoint = new RpcChannel(protocol.Channel);
                endpoint.Register("echo", (payload, _) => ValueTask.FromResult(payload));
                endpoint.Start();
                endpoints.Add(Tolerate(async () =>
                {
                    await using (endpoint)
                    {
                        await endpoint.Completion;
                    }
                }));
            }
        }
        catch (Exception ex) when (IsClosed(ex))
        {
        }

        await Task.WhenAll(endpoints);
    }

    // Failures a channel, stream or RPC endpoint may surface when the peer misbehaves or the multiplexer closes.
    private static bool IsClosed(Exception ex) =>
        ex is IOException or OperationCanceledException or ObjectDisposedException or RpcException;

    private static async Task Tolerate(Func<Task> work)
    {
        try
        {
            await work();
        }
        catch (Exception ex) when (IsClosed(ex))
        {
        }
    }

    private static void Negotiation(byte[] data)
    {
        try
        {
            RpcProtocol.Negotiate(data);
        }
        catch (MultiplexerException)
        {
        }
    }

    private static void MuxStreamHandshake(byte[] data) => MuxStream.TryDecodeHandshake(data, out _, out _);

    private static void Identity(byte[] data)
    {
        if (data.Length == 0)
        {
            return;
        }

        var record = data.AsSpan(1);
        try
        {
            switch (data[0] % 3)
            {
                case 0:
                    ContactRecord.Decode(record);
                    break;
                case 1:
                    DeviceDelegation.Decode(record);
                    break;
                default:
                    DeviceRevocation.Decode(record);
                    break;
            }
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
        }
    }

    private static void PeerIdText(byte[] data)
    {
        var text = Encoding.UTF8.GetString(data);
        PeerId.TryParse(text, out _);
        try
        {
            RecoveryPhrase.Decode(text);
        }
        catch (FormatException)
        {
        }
    }

    private static void KeyFile(byte[] data)
    {
        try
        {
            EncryptedKeyFile.Open(data, KeyFilePassphrase, "fuzz.key", KeyFileFuzzLimits);
        }
        catch (KeyFileException)
        {
        }
    }

    private static void Dht(byte[] data)
    {
        HyperDhtWireFormat.TryDecodePeerRecord(data, out _);
        HyperDhtWireFormat.TryDecodeLookupValue(data, out _);
    }

    private static void TlsHandshake(byte[] data, bool server) => Bounded(TlsHandshakeAsync(data, server), "TLS handshake");

    private static async Task TlsHandshakeAsync(byte[] data, bool server)
    {
        var transport = new FuzzInputStream(data);
        try
        {
            var session = server
                ? await TlsProvider.AcceptAsync(transport, TlsKey, TlsOptions)
                : await TlsProvider.ConnectToAnyPeerAsync(transport, TlsKey, TlsOptions);

            // Completing a handshake needs the peer's private keys, so fuzzed bytes never should.
            await session.DisposeAsync();
            throw new InvalidOperationException("A fuzzed TLS handshake completed.");
        }
        catch (SecureSessionException)
        {
        }
    }

    private static void Bounded(Task task, string what)
    {
        if (!((IAsyncResult)task).AsyncWaitHandle.WaitOne(Deadline))
        {
            throw new TimeoutException($"The {what} did not finish within {Deadline.TotalSeconds} s.");
        }

        task.GetAwaiter().GetResult();
    }
}
