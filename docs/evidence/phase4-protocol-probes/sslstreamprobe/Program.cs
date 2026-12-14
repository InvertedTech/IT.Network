using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

Console.WriteLine($"{System.Runtime.InteropServices.RuntimeInformation.OSDescription} | {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"MLDsa.IsSupported={MLDsa.IsSupported} MLKem.IsSupported={MLKem.IsSupported}");

X509Certificate2 MakeCert(string cn)
{
    using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    var req = new CertificateRequest($"CN={cn}", key);
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
        new OidCollection { new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2") }, false));
    using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    // Round-trip through PFX so the platform TLS stack gets a persisted-key certificate.
    return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx, "x"), "x", X509KeyStorageFlags.Exportable);
}

try
{
    if (args is ["client", var extPort])
    {
        var cc = MakeCert("client");
        using var t = new TcpClient();
        await t.ConnectAsync(IPAddress.Loopback, int.Parse(extPort));
        using var s = new SslStream(t.GetStream());
        await s.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "server",
            ClientCertificates = new X509CertificateCollection { cc },
            EnabledSslProtocols = SslProtocols.Tls13,
            RemoteCertificateValidationCallback = (_, c, _, _) => c is not null,
        });
        await s.WriteAsync("hello\n"u8.ToArray());
        await s.FlushAsync();
        Console.WriteLine($"RESULT: external client OK proto={s.SslProtocol} cipher={s.NegotiatedCipherSuite}");
        return;
    }

    var serverCert = MakeCert("server");
    var clientCert = MakeCert("client");
    Console.WriteLine($"cert key algorithm: {serverCert.GetKeyAlgorithm()} hasPrivateKey={serverCert.HasPrivateKey}");

    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var port = ((IPEndPoint)listener.LocalEndpoint).Port;
    string? serverSawClient = null;

    var serverTask = Task.Run(async () =>
    {
        using var tcp = await listener.AcceptTcpClientAsync();
        using var ssl = new SslStream(tcp.GetStream());
        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificateContext = SslStreamCertificateContext.Create(serverCert, null, offline: true),
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls13,
            RemoteCertificateValidationCallback = (_, c, _, e) => { serverSawClient = $"{c?.Subject} errors={e}"; return c is not null; },
        });
        var buf = new byte[5];
        await ssl.ReadExactlyAsync(buf);
        await ssl.WriteAsync(buf);
        return $"server: proto={ssl.SslProtocol} cipher={ssl.NegotiatedCipherSuite}";
    });

    using var client = new TcpClient();
    await client.ConnectAsync(IPAddress.Loopback, port);
    using var cssl = new SslStream(client.GetStream());
    string? clientSawServer = null;
    await cssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
    {
        TargetHost = "server",
        ClientCertificates = new X509CertificateCollection { clientCert },
        EnabledSslProtocols = SslProtocols.Tls13,
        RemoteCertificateValidationCallback = (_, c, _, e) => { clientSawServer = $"{c?.Subject} errors={e}"; return c is not null; },
    });
    await cssl.WriteAsync("hello"u8.ToArray());
    var echo = new byte[5];
    await cssl.ReadExactlyAsync(echo);
    Console.WriteLine(await serverTask);
    Console.WriteLine($"client: proto={cssl.SslProtocol} cipher={cssl.NegotiatedCipherSuite} mutual={cssl.IsMutuallyAuthenticated}");
    Console.WriteLine($"client saw server: {clientSawServer}");
    Console.WriteLine($"server saw client: {serverSawClient}");
    Console.WriteLine("RESULT: mutual ML-DSA-87 TLS 1.3 handshake OK");
}
catch (Exception ex)
{
    Console.WriteLine($"RESULT: FAILED {ex.GetType().Name}: {ex.Message}");
    for (var inner = ex.InnerException; inner is not null; inner = inner.InnerException)
    {
        Console.WriteLine($"  inner {inner.GetType().Name}: {inner.Message}");
    }
}
