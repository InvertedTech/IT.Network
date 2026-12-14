using Org.BouncyCastle.Tls;

namespace IT.Network.Security.Tls;

/// <summary>Exposes TLS 1.3 KeyUpdate on a BouncyCastle protocol. Callers serialize all calls with the session lock.</summary>
internal interface IRekeyingProtocol
{
    /// <summary>KeyUpdate messages sent, including automatic ones from BouncyCastle and responses to peer requests.</summary>
    long KeyUpdatesSent { get; }

    /// <summary>KeyUpdate messages received and applied.</summary>
    long KeyUpdatesReceived { get; }

    /// <summary>Queues a KeyUpdate that also requests the peer to update its sending keys.</summary>
    void RequestKeyUpdate();
}

internal sealed class RekeyingClientProtocol : TlsClientProtocol, IRekeyingProtocol
{
    public long KeyUpdatesSent { get; private set; }

    public long KeyUpdatesReceived { get; private set; }

    public void RequestKeyUpdate() => Send13KeyUpdate(true);

    protected override void Send13KeyUpdate(bool updateRequested)
    {
        base.Send13KeyUpdate(updateRequested);
        KeyUpdatesSent++;
    }

    protected override void Receive13KeyUpdate(MemoryStream buf)
    {
        base.Receive13KeyUpdate(buf);
        KeyUpdatesReceived++;
    }
}

internal sealed class RekeyingServerProtocol : TlsServerProtocol, IRekeyingProtocol
{
    public long KeyUpdatesSent { get; private set; }

    public long KeyUpdatesReceived { get; private set; }

    public void RequestKeyUpdate() => Send13KeyUpdate(true);

    protected override void Send13KeyUpdate(bool updateRequested)
    {
        base.Send13KeyUpdate(updateRequested);
        KeyUpdatesSent++;
    }

    protected override void Receive13KeyUpdate(MemoryStream buf)
    {
        base.Receive13KeyUpdate(buf);
        KeyUpdatesReceived++;
    }
}
