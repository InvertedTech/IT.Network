using System.Text;
using IT.Cryptography;
using IT.Identity;
using IT.Network.Multiplexing;

namespace IT.Network.Fuzz;

/// <summary>Valid inputs for each target, produced by the real encoders so the fuzzer starts from accepted input.</summary>
internal static class Seeds
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(30);

    public static IReadOnlyList<byte[]> Mux() => Run(MuxAsync());

    // What a peer sends to the fuzzed multiplexer: a plain channel message, a stream transfer and an RPC call, each alone
    // and all together.
    private static async Task<IReadOnlyList<byte[]>> MuxAsync() =>
    [
        await RecordClientAsync(async client =>
        {
            var channel = await client.OpenChannelAsync("fuzz/plain");
            await channel.SendAsync(1, "hello"u8.ToArray());
            await channel.ReceiveAsync();
        }),
        await RecordClientAsync(async client =>
        {
            await using var stream = await MuxStream.OpenAsync(client, "fuzz/stream");
            await stream.WriteAsync(new byte[3000]);
            await stream.CompleteWritesAsync();
            var buffer = new byte[64];
            while (await stream.ReadAsync(buffer) > 0)
            {
            }
        }),
        await RecordClientAsync(async client =>
        {
            var protocol = await client.OpenProtocolAsync(Targets.RpcDescriptor);
            await using var rpc = new RpcChannel(protocol.Channel);
            rpc.Start();
            await rpc.InvokeAsync("echo", "ping"u8.ToArray());
        }),
        await RecordClientAsync(async client =>
        {
            var channel = await client.OpenChannelAsync("fuzz/plain", "id"u8.ToArray());
            await channel.SendAsync(7, new byte[100]);
            await channel.ReceiveAsync();
            await using var stream = await MuxStream.OpenAsync(client, "fuzz/stream");
            await stream.WriteAsync("data"u8.ToArray());
            await stream.CompleteWritesAsync();
            var protocol = await client.OpenProtocolAsync(Targets.RpcDescriptor);
            await using var rpc = new RpcChannel(protocol.Channel);
            rpc.Start();
            await rpc.InvokeAsync("echo", new byte[10]);
            await channel.DisposeAsync();
        }),
    ];

    // Runs the scenario against a server that mirrors the fuzz target's listeners and returns the client's bytes.
    private static async Task<byte[]> RecordClientAsync(Func<Multiplexer, Task> scenario)
    {
        var (clientEnd, serverEnd) = RecordingDuplexStream.CreatePair();
        await using var client = new Multiplexer(clientEnd, options: null, logger: null, ownsStream: true);
        await using var server = new Multiplexer(serverEnd, options: null, logger: null, ownsStream: true);
        var plain = server.Listen("fuzz/plain");
        var streams = server.Listen("fuzz/stream");
        var rpc = server.ListenProtocol(Targets.RpcDescriptor);
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var channel = await plain.AcceptAsync();
                _ = Task.Run(async () =>
                {
                    await foreach (var message in channel.ReadAllAsync())
                    {
                        await channel.SendAsync(message.Type, message.Payload);
                    }
                });
            }
        });
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var stream = await MuxStream.AcceptAsync(streams);
                _ = Task.Run(async () =>
                {
                    var buffer = new byte[4096];
                    while (await stream.ReadAsync(buffer) > 0)
                    {
                    }

                    await stream.CompleteWritesAsync();
                });
            }
        });
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var protocol = await rpc.AcceptAsync();
                var endpoint = new RpcChannel(protocol.Channel);
                endpoint.Register("echo", (payload, _) => ValueTask.FromResult(payload));
                endpoint.Start();
            }
        });
        client.Start();
        server.Start();
        await scenario(client);
        return clientEnd.Written;
    }

    public static IReadOnlyList<byte[]> Negotiation() =>
    [
        Targets.RpcDescriptor.EncodeHandshake([]),
        Targets.RpcDescriptor.EncodeHandshake("application"u8),
        new ProtocolDescriptor("fuzz/rpc", 2, 9, ["b", "c"]).EncodeHandshake([1, 2, 3]),
    ];

    public static IReadOnlyList<byte[]> MuxStreamHandshake() =>
    [
        MuxStream.EncodeHandshake(256 * 1024, []),
        MuxStream.EncodeHandshake(1, "application"u8),
    ];

    public static IReadOnlyList<byte[]> Identity()
    {
        using var primary = IdentityKey.Generate();
        using var device = IdentityKey.Generate();
        var now = DateTimeOffset.UnixEpoch.AddYears(56);
        var contact = ContactRecord.Create(
            primary,
            1,
            [new ContactAddress("hyperdht", new byte[32]), new ContactAddress("ip4", [127, 0, 0, 1, 0x1F, 0x90])],
            now,
            now.AddDays(30));
        var delegation = DeviceDelegation.Create(primary, device.PublicKey, now, now.AddDays(365));
        var revocation = DeviceRevocation.Create(primary, delegation, now.AddDays(1));
        return [[0, .. contact.Encode()], [1, .. delegation.Encode()], [2, .. revocation.Encode()]];
    }

    public static IReadOnlyList<byte[]> PeerIdText()
    {
        using var key = IdentityKey.Generate();
        return
        [
            Encoding.UTF8.GetBytes(key.PublicKey.PeerId.ToString()),
            Encoding.UTF8.GetBytes(RecoveryPhrase.Encode(new byte[32])),
            Encoding.UTF8.GetBytes(key.ExportRecoveryPhrase()),
        ];
    }

    public static IReadOnlyList<byte[]> KeyFile() =>
    [
        EncryptedKeyFile.Seal("secret"u8, Targets.Passphrase, "fuzz.key", new Argon2idParameters(1, 8, 1), Targets.KeyFileLimits),
        EncryptedKeyFile.Seal(new byte[64], Targets.Passphrase, "fuzz.key", new Argon2idParameters(2, 16, 2), Targets.KeyFileLimits),
    ];

    // A find_peer value (public key, relay count, IPv4 relays) and lookup values (count, peers, optional bump).
    public static IReadOnlyList<byte[]> Dht()
    {
        byte[] peer = [.. Enumerable.Repeat((byte)0xAB, 32), 2, 127, 0, 0, 1, 0x39, 0x30, 10, 0, 0, 2, 0x50, 0x00];
        byte[] bare = [.. Enumerable.Repeat((byte)0xCD, 32), 0];
        return [peer, [1, .. peer], [2, .. peer, .. bare], [0], [1, .. bare, 0xFD, 0x01, 0x00]];
    }

    public static IReadOnlyList<byte[]> Tls(bool server) => Run(TlsAsync(server));

    // A real handshake between two endpoints; the target replays the bytes the untrusted side sent.
    private static async Task<IReadOnlyList<byte[]>> TlsAsync(bool server)
    {
        var (clientEnd, serverEnd) = RecordingDuplexStream.CreatePair();
        using var clientKey = IdentityKey.Generate();
        var accept = Targets.TlsProvider.AcceptAsync(serverEnd, Targets.TlsKey, Targets.TlsSessionOptions);
        var connect = Targets.TlsProvider.ConnectToAnyPeerAsync(clientEnd, clientKey, Targets.TlsSessionOptions);
        await using var serverSession = await accept;
        await using var clientSession = await connect;
        await clientSession.WriteAsync("ping"u8.ToArray());
        await clientSession.FlushAsync();
        var buffer = new byte[4];
        await serverSession.ReadExactlyAsync(buffer);
        return [server ? clientEnd.Written : serverEnd.Written];
    }

    private static IReadOnlyList<byte[]> Run(Task<IReadOnlyList<byte[]>> task)
    {
        if (!((IAsyncResult)task).AsyncWaitHandle.WaitOne(Deadline))
        {
            throw new TimeoutException("Seed generation did not finish.");
        }

        return task.GetAwaiter().GetResult();
    }
}
