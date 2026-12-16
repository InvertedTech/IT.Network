namespace IT.Network.Bench;

/// <summary>Command-line options.</summary>
internal sealed record BenchOptions
{
    public const string Usage = """
        Usage: IT.Network.Bench [options]
          Runs every scenario on an isolated loopback HyperDHT network (own bootstrapper, no public network access) and
          prints a Markdown report. Numbers describe this machine and run only; they are not performance promises.

          --connects N      connection setups per transport (default 20)
          --round-trips N   64-byte echo round trips per transport (default 500)
          --transfers N     bulk transfers per transport (default 5)
          --megabytes N     MiB per bulk transfer (default 32)
          --quick           --connects 3 --round-trips 50 --transfers 2 --megabytes 4 (smoke runs, for example CI)
          --json FILE       also write the report as JSON (no keys, peer IDs or addresses; see README.md)
          --timeout S       overall timeout in seconds (default 600)
        """;

    public int Connects { get; init; } = 20;

    public int RoundTrips { get; init; } = 500;

    public int Transfers { get; init; } = 5;

    public int Megabytes { get; init; } = 32;

    public string? JsonPath { get; init; }

    public int TimeoutSeconds { get; init; } = 600;

    public static bool TryParse(IReadOnlyList<string> args, out BenchOptions options, out string? error)
    {
        options = new BenchOptions();
        error = null;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (arg == "--quick")
            {
                options = options with { Connects = 3, RoundTrips = 50, Transfers = 2, Megabytes = 4 };
                continue;
            }

            if (i + 1 >= args.Count)
            {
                error = $"missing value for {arg}";
                return false;
            }

            var value = args[++i];
            if (arg == "--json")
            {
                options = options with { JsonPath = value };
                continue;
            }

            if (!int.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) || n < 1 || n > 100_000)
            {
                error = $"{arg} needs an integer from 1 to 100000";
                return false;
            }

            switch (arg)
            {
                case "--connects": options = options with { Connects = n }; break;
                case "--round-trips": options = options with { RoundTrips = n }; break;
                case "--transfers": options = options with { Transfers = n }; break;
                case "--megabytes" when n <= 4096: options = options with { Megabytes = n }; break;
                case "--timeout": options = options with { TimeoutSeconds = n }; break;
                default:
                    error = arg == "--megabytes" ? "--megabytes must be at most 4096" : $"unknown option {arg}";
                    return false;
            }
        }

        return true;
    }
}
