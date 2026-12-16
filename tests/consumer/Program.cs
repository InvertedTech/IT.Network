// Clean-consumer smoke test (native/consumer-test.sh, native/consumer-test.ps1): loads the packaged native assets through
// normal NuGet resolution, then exchanges bytes between two nodes on an isolated loopback network, first over a raw
// HyperDHT stream and then over the full stack (authenticated hybrid post-quantum TLS 1.3 adaptive session).
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

using IT.HyperDHT;
using IT.HyperDHT.Native;
using IT.Identity;
using IT.Network.Connectivity;
using IT.Network.Security.Tls;

var load = HyperDhtNativeLibrary.TryLoad();
Console.WriteLine($"runtime={load.RuntimeIdentifier} nativeLoaded={load.IsLoaded} {load.FailureReason}");
if (!load.IsLoaded)
{
    return 1;
}

using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
var ct = cts.Token;

int port;
using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
{
    probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
    port = ((IPEndPoint)probe.LocalEndPoint!).Port;
}

var bootstrapEndPoint = new IPEndPoint(IPAddress.Loopback, port);
await using var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(bootstrapEndPoint, cancellationToken: ct);

HyperDhtNodeOptions Options()
{
    var options = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
    options.BootstrapNodes.Add(bootstrapEndPoint);
    return options;
}

await using var serverNode = await HyperDhtNode.CreateAsync(Options(), cancellationToken: ct);
await using var clientNode = await HyperDhtNode.CreateAsync(Options(), cancellationToken: ct);
await serverNode.WaitForBootstrappedAsync(ct);
await clientNode.WaitForBootstrappedAsync(ct);

using var serverKey = HyperDhtKeyPair.Generate();
await using var server = await serverNode.ListenAsync(serverKey, cancellationToken: ct);
var accept = server.AcceptAsync(ct).AsTask();
await using var client = await clientNode.ConnectAsync(serverKey.PublicKey, cancellationToken: ct);
await using var accepted = await accept;

var message = "hello from a clean consumer"u8.ToArray();
await client.WriteAsync(message, ct);
var received = new byte[message.Length];
await accepted.ReadExactlyAsync(received, ct);
if (!received.AsSpan().SequenceEqual(message))
{
    Console.WriteLine("consumer FAILED: payload mismatch");
    return 1;
}

Console.WriteLine($"raw stream ok: {message.Length} bytes over an encrypted HyperDHT stream");

var provider = new TlsSecureSessionProvider();
using var serverIdentity = IdentityKey.Generate();
using var pqcServerKey = HyperDhtKeyPair.Generate();
using var pqcClientKey = HyperDhtKeyPair.Generate();
await using var listener = await AdaptiveListener.StartAsync(serverNode, pqcServerKey, provider, serverIdentity, new AdaptiveListenerOptions(), cancellationToken: ct);
using var clientIdentity = IdentityKey.Generate();
var connector = new AdaptiveConnector(clientNode, pqcClientKey, provider, clientIdentity, new AdaptiveConnectionOptions());
var acceptSession = listener.AcceptAsync(ct);
await using var connection = await connector.ConnectAsync(pqcServerKey.PublicKey, serverIdentity.PeerId, ct);
await using var session = await acceptSession;

var group = connection.Session.Transport!.Parameters.KeyExchangeGroup;
if (!group.Contains("MLKEM1024", StringComparison.Ordinal) || !connection.Session.Peer.PeerId.Equals(serverIdentity.PeerId))
{
    Console.WriteLine($"consumer FAILED: unexpected key exchange group {group} or peer");
    return 1;
}

var payload = RandomNumberGenerator.GetBytes(256 * 1024);
var send = connection.Session.WriteAsync(payload, ct).AsTask();
var echoed = new byte[payload.Length];
await session.ReadExactlyAsync(echoed, ct);
await send;
if (!echoed.AsSpan().SequenceEqual(payload))
{
    Console.WriteLine("consumer FAILED: PQC session payload mismatch");
    return 1;
}

Console.WriteLine($"consumer ok: {payload.Length} bytes over a {connection.Path} PQC session ({group})");
return 0;
