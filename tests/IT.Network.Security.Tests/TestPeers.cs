using System.Net;
using System.Net.Sockets;
using IT.Identity;
using IT.Network.Security.Tls;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace IT.Network.Security.Tests;

internal static class Loopback
{
    /// <summary>A connected pair of loopback TCP streams.</summary>
    public static async Task<(NetworkStream Client, NetworkStream Server)> CreatePairAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new TcpClient { NoDelay = true };
        var accept = listener.AcceptTcpClientAsync();
        await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
        var server = await accept;
        server.NoDelay = true;
        return (client.GetStream(ownsSocket: true), server.GetStream(ownsSocket: true));
    }

    public static NetworkStream GetStream(this TcpClient client, bool ownsSocket) => new(client.Client, ownsSocket);
}

/// <summary>Records everything written to the inner stream.</summary>
internal sealed class RecordingStream(Stream inner) : Stream
{
    private readonly MemoryStream _written = new();

    public byte[] Written
    {
        get
        {
            lock (_written)
            {
                return _written.ToArray();
            }
        }
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush() => inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        lock (_written)
        {
            _written.Write(buffer.Span);
        }

        return inner.WriteAsync(buffer, cancellationToken);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }

        base.Dispose(disposing);
    }
}

/// <summary>A blocking-mode BouncyCastle TLS client with configurable (possibly non-compliant) parameters.</summary>
internal sealed class CustomTlsClient(int[] groups, ProtocolVersion[] versions, IdentityKey? identity) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
{
    private readonly IdentityKey? _identity = identity;

    protected override ProtocolVersion[] GetSupportedVersions() => versions;

    protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) => groups;

    protected override int[] GetSupportedCipherSuites() => TlsSuite.CipherSuites;

    protected override IList<SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms() => [TlsSuite.MLDsa87];

    protected override IList<ProtocolName> GetProtocolNames() => [TlsSuite.ApplicationProtocol];

    public override TlsAuthentication GetAuthentication() => new Authentication(this);

    /// <summary>Runs a blocking handshake on a background thread.</summary>
    public static Task RunAsync(Stream transport, CustomTlsClient client) => Task.Run(() =>
    {
        var protocol = new TlsClientProtocol(transport);
        protocol.Connect(client);
        protocol.Close();
    });

    private sealed class Authentication(CustomTlsClient owner) : TlsAuthentication
    {
        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
        }

        public TlsCredentials? GetClientCredentials(CertificateRequest certificateRequest) =>
            owner._identity is null
                ? null
                : IdentityTlsSigner.CreateCredentials(owner.m_context, owner._identity, certificateRequest.GetCertificateRequestContext());
    }
}

/// <summary>A blocking-mode BouncyCastle TLS server that accepts only the given groups.</summary>
internal sealed class CustomTlsServer(int[] groups, IdentityKey identity) : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
{
    public override int[] GetSupportedGroups() => groups;

    protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

    public override TlsCredentials GetCredentials() => IdentityTlsSigner.CreateCredentials(m_context, identity, TlsUtilities.EmptyBytes);

    protected override IList<ProtocolName> GetProtocolNames() => [TlsSuite.ApplicationProtocol];

    public static Task RunAsync(Stream transport, CustomTlsServer server) => Task.Run(() => new TlsServerProtocol(transport).Accept(server));
}
