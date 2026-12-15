using System.Net;
using System.Net.Sockets;

namespace IT.HyperDHT;

/// <summary>Which DHT a node joins.</summary>
public enum HyperDhtNetwork
{
    /// <summary>
    /// An independent private or local network that uses only <see cref="HyperDhtNodeOptions.BootstrapNodes"/>. With no
    /// bootstrap nodes the node is isolated. This is the default, so the public network is never contacted unless
    /// explicitly requested.
    /// </summary>
    Private,

    /// <summary>The public Holepunch DHT, through the canonical public bootstrap nodes.</summary>
    Public,
}

/// <summary>Configuration for a <see cref="HyperDhtNode"/>.</summary>
public sealed class HyperDhtNodeOptions
{
    /// <summary>The network to join. Defaults to <see cref="HyperDhtNetwork.Private"/>.</summary>
    public HyperDhtNetwork Network { get; set; } = HyperDhtNetwork.Private;

    /// <summary>
    /// IPv4 bootstrap nodes for a <see cref="HyperDhtNetwork.Private"/> network. Must be empty for
    /// <see cref="HyperDhtNetwork.Public"/>. Host names must be resolved by the caller.
    /// </summary>
    public IList<IPEndPoint> BootstrapNodes { get; } = [];

    /// <summary>The IPv4 address to bind, or <see langword="null"/> for all interfaces.</summary>
    public IPAddress? BindAddress { get; set; }

    /// <summary>The UDP port to bind, or 0 for an ephemeral port.</summary>
    public ushort Port { get; set; }

    /// <summary>
    /// Start as a persistent (non-ephemeral) DHT node that stores records for others. Suitable for always-online nodes
    /// with a reachable address. Defaults to <see langword="false"/>; the native node may still become persistent on its
    /// own when it detects it is reachable.
    /// </summary>
    public bool Persistent { get; set; }

    /// <summary>The connection keep-alive interval, or <see langword="null"/> for the native default.</summary>
    public TimeSpan? ConnectionKeepAlive { get; set; }

    internal void Validate()
    {
        if (!Enum.IsDefined(Network))
        {
            throw new ArgumentException($"Unknown network {Network}.", nameof(Network));
        }

        if (Network == HyperDhtNetwork.Public && BootstrapNodes.Count > 0)
        {
            throw new ArgumentException("Bootstrap nodes are only valid for a private network.", nameof(BootstrapNodes));
        }

        foreach (var node in BootstrapNodes)
        {
            ArgumentNullException.ThrowIfNull(node, nameof(BootstrapNodes));
            if (node.AddressFamily != AddressFamily.InterNetwork || node.Port == 0)
            {
                throw new ArgumentException($"Bootstrap node {node} must be an IPv4 address with a non-zero port.", nameof(BootstrapNodes));
            }
        }

        if (BindAddress is not null && BindAddress.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The bind address must be IPv4.", nameof(BindAddress));
        }

        if (ConnectionKeepAlive is { } keepAlive && keepAlive <= TimeSpan.Zero)
        {
            throw new ArgumentException("The keep-alive interval must be positive.", nameof(ConnectionKeepAlive));
        }
    }
}

/// <summary>Options for <see cref="HyperDhtNode.ConnectAsync"/>.</summary>
public sealed class HyperDhtConnectOptions
{
    /// <summary>The local key pair for this connection, or <see langword="null"/> for the node's default key pair.</summary>
    public HyperDhtKeyPair? KeyPair { get; set; }

    /// <summary>Send the first holepunch probe before the server replies (native default: enabled).</summary>
    public bool FastOpen { get; set; } = true;

    /// <summary>Try the server's advertised LAN addresses before holepunching (native default: enabled).</summary>
    public bool LocalConnection { get; set; } = true;

    /// <summary>
    /// The 32-byte public key of a blind-relay node (see <see cref="HyperDhtNode.StartRelayAsync"/>), or
    /// <see langword="null"/> for none. The relay is offered to the server and used when no direct path is available.
    /// The encrypted stream runs end to end through the relay, which only forwards packets.
    /// </summary>
    public ReadOnlyMemory<byte>? RelayThrough { get; set; }

    /// <summary>The keep-alive interval of the relay session, or <see langword="null"/> for the native default (5 s).</summary>
    public TimeSpan? RelayKeepAlive { get; set; }

    internal void Validate()
    {
        HyperDhtRelayOptions.ValidateRelay(RelayThrough, RelayKeepAlive, nameof(RelayThrough));
    }
}

/// <summary>An incoming connection attempt presented to <see cref="HyperDhtServerOptions.Firewall"/>.</summary>
/// <param name="RemotePublicKey">The connecting peer's public key.</param>
/// <param name="RemoteEndPoint">The address the attempt arrived from.</param>
public sealed record HyperDhtFirewallRequest(ReadOnlyMemory<byte> RemotePublicKey, IPEndPoint RemoteEndPoint);

/// <summary>Options for <see cref="HyperDhtNode.ListenAsync"/>.</summary>
public sealed class HyperDhtServerOptions
{
    /// <summary>
    /// Maximum number of connections that are opening or waiting in <see cref="HyperDhtServer.AcceptAsync"/>. Further
    /// connections are aborted. Defaults to 64.
    /// </summary>
    public int AcceptBacklog { get; set; } = 64;

    /// <summary>
    /// Optional predicate run before the handshake completes; return <see langword="true"/> to accept. It runs on the
    /// native loop thread, so it must be fast and must not block. An exception rejects the connection.
    /// </summary>
    public Func<HyperDhtFirewallRequest, bool>? Firewall { get; set; }

    /// <summary>
    /// Allow holepunching for incoming connections. Defaults to <see langword="true"/>. With holepunching disabled, peers
    /// that cannot connect directly must pair through <see cref="RelayThrough"/>.
    /// </summary>
    public bool Holepunch { get; set; } = true;

    /// <summary>
    /// The 32-byte public key of a blind-relay node offered to connecting peers, or <see langword="null"/> for none.
    /// </summary>
    public ReadOnlyMemory<byte>? RelayThrough { get; set; }

    /// <summary>The keep-alive interval of the relay session, or <see langword="null"/> for the native default (5 s).</summary>
    public TimeSpan? RelayKeepAlive { get; set; }

    internal void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(AcceptBacklog, 1, nameof(AcceptBacklog));
        HyperDhtRelayOptions.ValidateRelay(RelayThrough, RelayKeepAlive, nameof(RelayThrough));
    }
}
