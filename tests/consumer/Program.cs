// Clean-consumer smoke test (native/consumer-test.sh): loads the packaged native assets through normal NuGet
// resolution and exchanges bytes between two nodes on an isolated loopback network.
using System.Net;
using System.Net.Sockets;

using IT.HyperDHT;
using IT.HyperDHT.Native;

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

Console.WriteLine($"consumer ok: {message.Length} bytes over an encrypted HyperDHT stream");
return 0;
