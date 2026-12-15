using System.Globalization;
using System.Net;
using System.Net.Sockets;

using IT.HyperDHT;

namespace IT.Network.Relay;

/// <summary>What the process was asked to do.</summary>
internal enum RelayCommand
{
    Run,
    InitKey,
    PrintPublicKey,
    HealthCheck,
}

/// <summary>Relay service settings from command-line arguments, falling back to environment variables.</summary>
internal sealed record RelaySettings(
    RelayCommand Command,
    HyperDhtNetwork Network,
    IReadOnlyList<IPEndPoint> BootstrapNodes,
    IPAddress? BindAddress,
    ushort Port,
    string KeyFile,
    string PassphraseFile,
    HyperDhtRelayOptions Limits,
    string HealthFile,
    TimeSpan StatsInterval,
    bool JsonLogs)
{
    public const ushort DefaultPort = 49738;
    public const string DefaultKeyFile = "/data/relay.key";
    public const string DefaultPassphraseFile = "/run/secrets/itnet-relay-passphrase";
    public const string DefaultHealthFile = "/tmp/itnet-relay.health";

    public const string Usage = """
        IT.Network.Relay: a blind relay for HyperDHT peers that cannot connect directly. Peers' streams stay end-to-end
        encrypted; the relay forwards packets and cannot read payload.

        Commands (default: run the relay):
          --init-key            Create a new relay key file (refuses to overwrite) and print its public key.
          --print-public-key    Print the public key of the existing key file.
          --healthcheck         Exit 0 if the heartbeat of a running instance is fresh, else 1.
          --help

        Options (each falls back to the environment variable shown):
          --network <name>          ITNET_RELAY_NETWORK          private (default) or public.
          --bootstrap <list>        ITNET_RELAY_BOOTSTRAP        Comma-separated IPv4 host:port bootstrap nodes. Required
                                                                 for a private network; not allowed for public.
          --bind <ipv4>             ITNET_RELAY_BIND             IPv4 address to bind (default all interfaces).
          --port <port>             ITNET_RELAY_PORT             UDP port (default 49738; 0 for ephemeral).
          --key-file <path>         ITNET_RELAY_KEY_FILE         Encrypted relay key (default /data/relay.key).
          --passphrase-file <path>  ITNET_RELAY_PASSPHRASE_FILE  File holding the key passphrase, at least 16 bytes
                                                                 (default /run/secrets/itnet-relay-passphrase).
          --health-file <path>      ITNET_RELAY_HEALTH_FILE      Heartbeat file (default /tmp/itnet-relay.health).
          --stats-interval <s>      ITNET_RELAY_STATS_INTERVAL   Seconds between statistics log lines (default 60).
          --log-format <fmt>        ITNET_RELAY_LOG_FORMAT       simple (default) or json.

        Limits (defaults in parentheses):
          --max-sessions <n>           ITNET_RELAY_MAX_SESSIONS           Concurrent clients (1024).
          --max-sessions-per-key <n>   ITNET_RELAY_MAX_SESSIONS_PER_KEY   Concurrent clients per client key (8).
          --max-pairs <n>              ITNET_RELAY_MAX_PAIRS              Relayed pairs (512).
          --max-pairs-per-key <n>      ITNET_RELAY_MAX_PAIRS_PER_KEY      Pending plus active pairs per key (16).
          --max-pending <n>            ITNET_RELAY_MAX_PENDING            Unmatched pair requests (1024).
          --pairing-timeout <s>        ITNET_RELAY_PAIRING_TIMEOUT        Unmatched request lifetime (15).
          --idle-timeout <s>           ITNET_RELAY_IDLE_TIMEOUT           Idle pair teardown (60).
          --ban <s>                    ITNET_RELAY_BAN                    Temporary ban length (60).
          --max-pair-rate <bytes/s>    ITNET_RELAY_MAX_PAIR_RATE          Per-pair cap; exceeding it closes the pair and
                                                                          bans the sender (unlimited).
          --max-relay-rate <bytes/s>   ITNET_RELAY_MAX_RELAY_RATE         Relay-wide cap; while exceeded new pairs are
                                                                          refused (unlimited).
        """;

    private static readonly string[] Flags = ["--init-key", "--print-public-key", "--healthcheck"];

    private static readonly (string Option, string Variable)[] Options =
    [
        ("--network", "ITNET_RELAY_NETWORK"),
        ("--bootstrap", "ITNET_RELAY_BOOTSTRAP"),
        ("--bind", "ITNET_RELAY_BIND"),
        ("--port", "ITNET_RELAY_PORT"),
        ("--key-file", "ITNET_RELAY_KEY_FILE"),
        ("--passphrase-file", "ITNET_RELAY_PASSPHRASE_FILE"),
        ("--health-file", "ITNET_RELAY_HEALTH_FILE"),
        ("--stats-interval", "ITNET_RELAY_STATS_INTERVAL"),
        ("--log-format", "ITNET_RELAY_LOG_FORMAT"),
        ("--max-sessions", "ITNET_RELAY_MAX_SESSIONS"),
        ("--max-sessions-per-key", "ITNET_RELAY_MAX_SESSIONS_PER_KEY"),
        ("--max-pairs", "ITNET_RELAY_MAX_PAIRS"),
        ("--max-pairs-per-key", "ITNET_RELAY_MAX_PAIRS_PER_KEY"),
        ("--max-pending", "ITNET_RELAY_MAX_PENDING"),
        ("--pairing-timeout", "ITNET_RELAY_PAIRING_TIMEOUT"),
        ("--idle-timeout", "ITNET_RELAY_IDLE_TIMEOUT"),
        ("--ban", "ITNET_RELAY_BAN"),
        ("--max-pair-rate", "ITNET_RELAY_MAX_PAIR_RATE"),
        ("--max-relay-rate", "ITNET_RELAY_MAX_RELAY_RATE"),
    ];

    /// <summary>Parses settings, returning an error message instead of throwing for invalid input.</summary>
    public static bool TryParse(IReadOnlyList<string> args, Func<string, string?> environment, out RelaySettings? settings, out string? error)
    {
        settings = null;
        error = null;
        var values = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (option, variable) in Options)
        {
            values[option] = environment(variable);
        }

        RelayCommand? command = null;
        for (var i = 0; i < args.Count; i++)
        {
            var name = args[i];
            if (Array.IndexOf(Flags, name) >= 0)
            {
                var flag = name switch
                {
                    "--init-key" => RelayCommand.InitKey,
                    "--print-public-key" => RelayCommand.PrintPublicKey,
                    _ => RelayCommand.HealthCheck,
                };
                if (command is not null && command != flag)
                {
                    error = "Only one of --init-key, --print-public-key and --healthcheck may be given.";
                    return false;
                }

                command = flag;
                continue;
            }

            if (!values.ContainsKey(name))
            {
                error = $"Unknown argument '{name}'.";
                return false;
            }

            if (i + 1 >= args.Count)
            {
                error = $"Missing value for '{name}'.";
                return false;
            }

            values[name] = args[++i];
        }

        string Value(string option, string fallback) => string.IsNullOrWhiteSpace(values[option]) ? fallback : values[option]!.Trim();

        var json = false;
        switch (Value("--log-format", "simple"))
        {
            case "simple":
                break;
            case "json":
                json = true;
                break;
            default:
                error = $"Unsupported log format '{values["--log-format"]}'; use simple or json.";
                return false;
        }

        var network = HyperDhtNetwork.Private;
        switch (Value("--network", "private"))
        {
            case "private":
                break;
            case "public":
                network = HyperDhtNetwork.Public;
                break;
            default:
                error = $"Unsupported network '{values["--network"]}'; use private or public.";
                return false;
        }

        var bootstrap = new List<IPEndPoint>();
        foreach (var item in Value("--bootstrap", string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!TryParseEndPoint(item, out var endPoint))
            {
                error = $"--bootstrap entries must be dotted-quad IPv4 host:port (got '{item}'). Hostnames are not resolved.";
                return false;
            }

            bootstrap.Add(endPoint);
        }

        if (command is null or RelayCommand.Run)
        {
            if (network == HyperDhtNetwork.Private && bootstrap.Count == 0)
            {
                error = "A private network needs at least one --bootstrap node; an isolated relay is useless.";
                return false;
            }

            if (network == HyperDhtNetwork.Public && bootstrap.Count > 0)
            {
                error = "--bootstrap is only valid with --network private.";
                return false;
            }
        }

        IPAddress? bind = null;
        var bindText = Value("--bind", string.Empty);
        if (bindText.Length > 0 && !TryParseIPv4(bindText, out bind))
        {
            error = $"--bind must be a dotted-quad IPv4 address (got '{bindText}').";
            return false;
        }

        if (!TryParseInt(Value("--port", DefaultPort.ToString(CultureInfo.InvariantCulture)), 0, ushort.MaxValue, out var port))
        {
            error = $"--port must be 0-65535 (got '{values["--port"]}').";
            return false;
        }

        if (!TryParseInt(Value("--stats-interval", "60"), 1, 86_400, out var statsSeconds))
        {
            error = $"--stats-interval must be 1-86400 seconds (got '{values["--stats-interval"]}').";
            return false;
        }

        var limits = new HyperDhtRelayOptions();
        if (!Count("--max-sessions", limits.MaxSessions, v => limits.MaxSessions = v, out error)
            || !Count("--max-sessions-per-key", limits.MaxSessionsPerKey, v => limits.MaxSessionsPerKey = v, out error)
            || !Count("--max-pairs", limits.MaxPairs, v => limits.MaxPairs = v, out error)
            || !Count("--max-pairs-per-key", limits.MaxPairsPerKey, v => limits.MaxPairsPerKey = v, out error)
            || !Count("--max-pending", limits.MaxPendingPairings, v => limits.MaxPendingPairings = v, out error)
            || !Seconds("--pairing-timeout", limits.PairingTimeout, v => limits.PairingTimeout = v, out error)
            || !Seconds("--idle-timeout", limits.IdleTimeout, v => limits.IdleTimeout = v, out error)
            || !Seconds("--ban", limits.BanDuration, v => limits.BanDuration = v, out error)
            || !Rate("--max-pair-rate", v => limits.MaxPairBytesPerSecond = v, out error)
            || !Rate("--max-relay-rate", v => limits.MaxRelayBytesPerSecond = v, out error))
        {
            return false;
        }

        settings = new RelaySettings(
            command ?? RelayCommand.Run,
            network,
            bootstrap,
            bind,
            (ushort)port,
            Value("--key-file", DefaultKeyFile),
            Value("--passphrase-file", DefaultPassphraseFile),
            limits,
            Value("--health-file", DefaultHealthFile),
            TimeSpan.FromSeconds(statsSeconds),
            json);
        return true;

        bool Count(string option, int fallback, Action<int> set, out string? message)
        {
            message = null;
            if (!TryParseInt(Value(option, fallback.ToString(CultureInfo.InvariantCulture)), 1, 1_000_000, out var value))
            {
                message = $"{option} must be 1-1000000 (got '{values[option]}').";
                return false;
            }

            set(value);
            return true;
        }

        bool Seconds(string option, TimeSpan fallback, Action<TimeSpan> set, out string? message)
        {
            message = null;
            if (!TryParseInt(Value(option, ((int)fallback.TotalSeconds).ToString(CultureInfo.InvariantCulture)), 1, 86_400, out var value))
            {
                message = $"{option} must be 1-86400 seconds (got '{values[option]}').";
                return false;
            }

            set(TimeSpan.FromSeconds(value));
            return true;
        }

        bool Rate(string option, Action<long?> set, out string? message)
        {
            message = null;
            var text = Value(option, string.Empty);
            if (text.Length == 0)
            {
                return true;
            }

            if (!long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value) || value < 1)
            {
                message = $"{option} must be a positive number of bytes per second (got '{text}').";
                return false;
            }

            set(value);
            return true;
        }
    }

    private static bool TryParseInt(string text, int min, int max, out int value) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= min && value <= max;

    private static bool TryParseIPv4(string text, out IPAddress? address) =>
        IPAddress.TryParse(text, out address) && address.AddressFamily == AddressFamily.InterNetwork && text.Split('.').Length == 4;

    private static bool TryParseEndPoint(string text, out IPEndPoint endPoint)
    {
        endPoint = null!;
        var colon = text.LastIndexOf(':');
        if (colon <= 0
            || !TryParseIPv4(text[..colon], out var address)
            || address!.Equals(IPAddress.Any)
            || !TryParseInt(text[(colon + 1)..], 1, ushort.MaxValue, out var port))
        {
            return false;
        }

        endPoint = new IPEndPoint(address, port);
        return true;
    }
}
