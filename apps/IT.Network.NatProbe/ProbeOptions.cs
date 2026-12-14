using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace IT.Network.NatProbe;

internal enum ProbeCommand
{
    Listen,
    Connect,
}

/// <summary>Parsed command line of the probe.</summary>
internal sealed record ProbeOptions(
    ProbeCommand Command,
    IReadOnlyList<IPEndPoint> Bootstrap,
    bool Public,
    IPAddress? BindAddress,
    ushort Port,
    byte[]? RemoteKey,
    int Bytes,
    int Pings,
    TimeSpan Timeout,
    TimeSpan? Duration,
    bool ShowAddresses,
    bool LocalConnection)
{
    public const int DefaultBytes = 1024 * 1024;
    public const int MaxBytes = 256 * 1024 * 1024;
    public const int DefaultPings = 10;
    public const int MaxPings = 1000;
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);

    public const string Usage = """
        IT.Network.NatProbe: opt-in real-network HyperDHT connectivity probe. Output is one JSON object per line.

        Commands:
          listen   Start a node, listen under a fresh key pair and echo every byte back. Prints the public key.
          connect  Connect to a listener's public key, measure connect time and RTT, and verify an echoed payload.

        Network (one of):
          --bootstrap <ipv4:port>[,<ipv4:port>...]  Private network bootstrap nodes (no host names).
          --public                                  Use the public HyperDHT network instead (explicit opt-in).

        Options:
          --key <hex>          connect: the listener's 32-byte public key (64 hex characters). Required.
          --bytes <n>          connect: echoed payload size (default 1048576, max 268435456).
          --pings <n>          connect: RTT samples (default 10, max 1000).
          --timeout <seconds>  connect: timeout for the whole run (default 60).
          --duration <seconds> listen: stop after this long (default: until Ctrl+C or SIGTERM).
          --bind <ipv4>        Local IPv4 address to bind (default: all interfaces).
          --port <port>        UDP port to bind (default: ephemeral).
          --no-local           connect: disable the same-LAN shortcut, forcing the NAT traversal path.
          --show-ips           Print full IP addresses. By default addresses are reduced to their class
                               (public/private/cgnat/loopback/...) plus port.
          --help

        Exit codes: 0 success, 2 probe failed (connect error or payload mismatch), 64 usage error, 70 runtime failure.
        """;

    /// <summary>Parses arguments, returning an error message instead of throwing for invalid input.</summary>
    public static bool TryParse(IReadOnlyList<string> args, out ProbeOptions? options, out string? error)
    {
        options = null;
        error = null;
        if (args.Count == 0)
        {
            error = "Missing command (listen or connect).";
            return false;
        }

        ProbeCommand command;
        switch (args[0])
        {
            case "listen":
                command = ProbeCommand.Listen;
                break;
            case "connect":
                command = ProbeCommand.Connect;
                break;
            default:
                error = $"Unknown command '{args[0]}'; use listen or connect.";
                return false;
        }

        var bootstrap = new List<IPEndPoint>();
        var usePublic = false;
        IPAddress? bindAddress = null;
        ushort port = 0;
        byte[]? key = null;
        var bytes = DefaultBytes;
        var pings = DefaultPings;
        var timeout = DefaultTimeout;
        TimeSpan? duration = null;
        var showAddresses = false;
        var localConnection = true;

        for (var i = 1; i < args.Count; i++)
        {
            var name = args[i];
            switch (name)
            {
                case "--public":
                    usePublic = true;
                    continue;
                case "--show-ips":
                    showAddresses = true;
                    continue;
                case "--no-local":
                    localConnection = false;
                    continue;
            }

            if (i + 1 >= args.Count)
            {
                error = $"Unknown or incomplete argument '{name}'.";
                return false;
            }

            var value = args[++i];
            switch (name)
            {
                case "--bootstrap":
                    foreach (var entry in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        if (!TryParseEndPoint(entry, out var endPoint))
                        {
                            error = $"--bootstrap entry '{entry}' must be <dotted-quad ipv4>:<port 1-65535>. Host names are not resolved.";
                            return false;
                        }

                        bootstrap.Add(endPoint!);
                    }

                    break;
                case "--key":
                    if (value.Length != 64 || !TryParseHex(value, out key))
                    {
                        error = "--key must be 64 hex characters (a 32-byte public key).";
                        return false;
                    }

                    break;
                case "--bytes":
                    if (!TryParseInt(value, 1, MaxBytes, out bytes))
                    {
                        error = $"--bytes must be 1-{MaxBytes}.";
                        return false;
                    }

                    break;
                case "--pings":
                    if (!TryParseInt(value, 0, MaxPings, out pings))
                    {
                        error = $"--pings must be 0-{MaxPings}.";
                        return false;
                    }

                    break;
                case "--timeout":
                    if (!TryParseInt(value, 1, 3600, out var timeoutSeconds))
                    {
                        error = "--timeout must be 1-3600 seconds.";
                        return false;
                    }

                    timeout = TimeSpan.FromSeconds(timeoutSeconds);
                    break;
                case "--duration":
                    if (!TryParseInt(value, 1, 86400, out var durationSeconds))
                    {
                        error = "--duration must be 1-86400 seconds.";
                        return false;
                    }

                    duration = TimeSpan.FromSeconds(durationSeconds);
                    break;
                case "--bind":
                    if (value.Split('.').Length != 4
                        || !IPAddress.TryParse(value, out bindAddress)
                        || bindAddress.AddressFamily != AddressFamily.InterNetwork)
                    {
                        error = "--bind must be a dotted-quad IPv4 address.";
                        return false;
                    }

                    break;
                case "--port":
                    if (!TryParseInt(value, 1, 65535, out var portNumber))
                    {
                        error = "--port must be 1-65535.";
                        return false;
                    }

                    port = (ushort)portNumber;
                    break;
                default:
                    error = $"Unknown argument '{name}'.";
                    return false;
            }
        }

        if (usePublic == (bootstrap.Count > 0))
        {
            error = "Specify exactly one network: --bootstrap <nodes> (private) or --public.";
            return false;
        }

        if (command == ProbeCommand.Connect && key is null)
        {
            error = "connect requires --key.";
            return false;
        }

        if (command == ProbeCommand.Listen && key is not null)
        {
            error = "--key is only valid for connect.";
            return false;
        }

        options = new ProbeOptions(command, bootstrap, usePublic, bindAddress, port, key, bytes, pings, timeout, duration, showAddresses, localConnection);
        return true;
    }

    private static bool TryParseEndPoint(string text, out IPEndPoint? endPoint)
    {
        endPoint = null;
        var colon = text.LastIndexOf(':');
        if (colon <= 0)
        {
            return false;
        }

        var host = text[..colon];
        if (host.Split('.').Length != 4
            || !IPAddress.TryParse(host, out var address)
            || address.AddressFamily != AddressFamily.InterNetwork
            || address.Equals(IPAddress.Any)
            || !TryParseInt(text[(colon + 1)..], 1, 65535, out var port))
        {
            return false;
        }

        endPoint = new IPEndPoint(address, port);
        return true;
    }

    private static bool TryParseInt(string text, int min, int max, out int value) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= min && value <= max;

    private static bool TryParseHex(string text, out byte[]? bytes)
    {
        try
        {
            bytes = Convert.FromHexString(text);
            return true;
        }
        catch (FormatException)
        {
            bytes = null;
            return false;
        }
    }
}
