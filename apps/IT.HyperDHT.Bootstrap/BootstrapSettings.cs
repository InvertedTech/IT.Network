using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace IT.HyperDHT.Bootstrap;

/// <summary>Bootstrap service settings from command-line arguments, falling back to environment variables.</summary>
internal sealed record BootstrapSettings(IPEndPoint EndPoint, IPAddress? BindAddress, string HealthFile, bool JsonLogs)
{
    public const int DefaultPort = 49737;
    public const string DefaultHealthFile = "/tmp/itnet-bootstrap.health";

    public const string Usage = """
        IT.HyperDHT.Bootstrap: a HyperDHT bootstrap node for private networks.

        Options (each falls back to the environment variable shown):
          --host <ipv4>         ITNET_BOOTSTRAP_HOST   Required. The IPv4 address peers use to reach this node (not
                                                       0.0.0.0). The node derives its DHT id from host:port and, unless
                                                       --bind is given, binds to it, so it must then be local.
          --bind <ipv4>         ITNET_BOOTSTRAP_BIND   IPv4 address to bind instead of --host (0.0.0.0 allowed). Use it
                                                       behind 1:1 NAT (cloud VM, published container port), where --host
                                                       is the public address and is not assigned to this machine.
          --port <port>         ITNET_BOOTSTRAP_PORT   UDP port (default 49737).
          --health-file <path>  ITNET_BOOTSTRAP_HEALTH_FILE  Heartbeat file (default /tmp/itnet-bootstrap.health).
          --log-format <fmt>    ITNET_BOOTSTRAP_LOG_FORMAT   simple (default) or json.
          --healthcheck         Exit 0 if the heartbeat of a running instance is fresh, else 1.
          --help
        """;

    /// <summary>Parses settings, returning an error message instead of throwing for invalid input.</summary>
    public static bool TryParse(IReadOnlyList<string> args, Func<string, string?> environment, out BootstrapSettings? settings, out bool healthCheck, out string? error)
    {
        settings = null;
        healthCheck = false;
        error = null;
        string? host = environment("ITNET_BOOTSTRAP_HOST");
        string? bind = environment("ITNET_BOOTSTRAP_BIND");
        string? port = environment("ITNET_BOOTSTRAP_PORT");
        string? healthFile = environment("ITNET_BOOTSTRAP_HEALTH_FILE");
        string? logFormat = environment("ITNET_BOOTSTRAP_LOG_FORMAT");

        for (var i = 0; i < args.Count; i++)
        {
            var name = args[i];
            if (name == "--healthcheck")
            {
                healthCheck = true;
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
                case "--host":
                    host = value;
                    break;
                case "--bind":
                    bind = value;
                    break;
                case "--port":
                    port = value;
                    break;
                case "--health-file":
                    healthFile = value;
                    break;
                case "--log-format":
                    logFormat = value;
                    break;
                default:
                    error = $"Unknown argument '{name}'.";
                    return false;
            }
        }

        healthFile = string.IsNullOrWhiteSpace(healthFile) ? DefaultHealthFile : healthFile;
        var json = false;
        switch (string.IsNullOrWhiteSpace(logFormat) ? "simple" : logFormat)
        {
            case "simple":
                break;
            case "json":
                json = true;
                break;
            default:
                error = $"Unsupported log format '{logFormat}'; use simple or json.";
                return false;
        }

        if (healthCheck)
        {
            settings = new BootstrapSettings(new IPEndPoint(IPAddress.Loopback, DefaultPort), null, healthFile, json);
            return true;
        }

        if (string.IsNullOrWhiteSpace(host)
            || !IPAddress.TryParse(host, out var address)
            || address.AddressFamily != AddressFamily.InterNetwork
            || address.Equals(IPAddress.Any)
            || host.Split('.').Length != 4)
        {
            error = $"--host must be a concrete dotted-quad IPv4 address (got '{host}'). Hostnames are not resolved.";
            return false;
        }

        IPAddress? bindAddress = null;
        if (!string.IsNullOrWhiteSpace(bind)
            && (!IPAddress.TryParse(bind, out bindAddress)
                || bindAddress.AddressFamily != AddressFamily.InterNetwork
                || bind.Split('.').Length != 4))
        {
            error = $"--bind must be a dotted-quad IPv4 address (got '{bind}'). Hostnames are not resolved.";
            return false;
        }

        var portNumber = DefaultPort;
        if (!string.IsNullOrWhiteSpace(port)
            && (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out portNumber) || portNumber is < 1 or > 65535))
        {
            error = $"--port must be 1-65535 (got '{port}').";
            return false;
        }

        settings = new BootstrapSettings(new IPEndPoint(address, portNumber), bindAddress, healthFile, json);
        return true;
    }
}
