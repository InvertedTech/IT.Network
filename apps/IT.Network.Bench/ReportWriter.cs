using System.Globalization;
using System.Text;
using System.Text.Json;

namespace IT.Network.Bench;

/// <summary>Writes a <see cref="BenchReport"/> as Markdown or JSON. Neither contains keys, peer IDs or addresses.</summary>
internal static class ReportWriter
{
    public const int JsonFormatVersion = 1;

    public static string ToMarkdown(BenchReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        var e = report.Environment;
        var s = report.PqcSession;
        var md = new StringBuilder();
        md.AppendLine(CultureInfo.InvariantCulture, $"# IT.Network benchmark ({e.StartedAt:yyyy-MM-dd HH:mm} UTC)");
        md.AppendLine();
        md.AppendLine(CultureInfo.InvariantCulture, $"- Platform: {e.Os}, {e.OsArchitecture} (process {e.ProcessArchitecture}), RID {e.RuntimeIdentifier}, native {e.NativeRuntime}, {e.ProcessorCount} logical CPUs");
        md.AppendLine(CultureInfo.InvariantCulture, $"- Runtime: {e.Framework}, {(e.ServerGc ? "server" : "workstation")} GC; IT.Network {e.Version}");
        md.AppendLine(CultureInfo.InvariantCulture, $"- Network: isolated loopback HyperDHT (own bootstrapper), both peers in one process; path {report.PqcPath}");
        md.AppendLine(CultureInfo.InvariantCulture, $"- PQC session: {s.ProtocolVersion}, {s.CipherSuite}, {s.KeyExchangeGroup}, {s.SignatureScheme} ({s.ProviderName})");
        md.AppendLine("- One unmeasured warm-up connection per transport. Percentiles are nearest-rank. Allocations are managed bytes per iteration for both peers; native memory is not included.");
        md.AppendLine();
        md.AppendLine("| Scenario | Unit | n | min | p50 | p90 | p99 | max | mean | stddev | alloc/iter |");
        md.AppendLine("|---|---|---|---|---|---|---|---|---|---|---|");
        foreach (var r in report.Results)
        {
            var d = r.Distribution;
            md.AppendLine(CultureInfo.InvariantCulture,
                $"| {r.Name} | {r.Unit} | {d.Count} | {F(d.Min)} | {F(d.P50)} | {F(d.P90)} | {F(d.P99)} | {F(d.Max)} | {F(d.Mean)} | {F(d.StdDev)} | {Bytes(r.AllocatedBytes)} |");
        }

        md.AppendLine();
        foreach (var r in report.Results)
        {
            md.AppendLine(CultureInfo.InvariantCulture, $"- `{r.Name}`: {r.Description}");
        }

        md.AppendLine();
        md.AppendLine(CultureInfo.InvariantCulture,
            $"Process: peak working set {Bytes(report.PeakWorkingSetBytes)}, managed heap {Bytes(report.ManagedHeapBytes)}, GC collections gen0/1/2 {string.Join('/', report.GcCollections)}; elapsed {report.Elapsed.TotalSeconds:F1} s.");
        var n = report.ClientNodeStatistics;
        md.AppendLine(CultureInfo.InvariantCulture,
            $"Client node statistics: punches consistent/random/open {n.PunchesConsistent}/{n.PunchesRandom}/{n.PunchesOpen}, relay attempts/successes/aborts {n.RelayAttempts}/{n.RelaySuccesses}/{n.RelayAborts}.");
        return md.ToString();
    }

    public static void WriteJson(BenchReport report, Stream output)
    {
        ArgumentNullException.ThrowIfNull(report);
        using var w = new Utf8JsonWriter(output, new JsonWriterOptions { Indented = true });
        var e = report.Environment;
        w.WriteStartObject();
        w.WriteNumber("format", JsonFormatVersion);
        w.WriteStartObject("environment");
        w.WriteString("startedAt", e.StartedAt);
        w.WriteString("os", e.Os);
        w.WriteString("osArchitecture", e.OsArchitecture);
        w.WriteString("processArchitecture", e.ProcessArchitecture);
        w.WriteString("runtimeIdentifier", e.RuntimeIdentifier);
        w.WriteString("nativeRuntime", e.NativeRuntime);
        w.WriteString("framework", e.Framework);
        w.WriteNumber("processorCount", e.ProcessorCount);
        w.WriteBoolean("serverGc", e.ServerGc);
        w.WriteString("version", e.Version);
        w.WriteString("network", "isolated loopback, one process");
        w.WriteEndObject();
        w.WriteStartObject("options");
        w.WriteNumber("connects", report.Options.Connects);
        w.WriteNumber("roundTrips", report.Options.RoundTrips);
        w.WriteNumber("transfers", report.Options.Transfers);
        w.WriteNumber("megabytes", report.Options.Megabytes);
        w.WriteEndObject();
        w.WriteStartObject("pqcSession");
        w.WriteString("path", report.PqcPath);
        w.WriteString("provider", report.PqcSession.ProviderName);
        w.WriteString("protocol", report.PqcSession.ProtocolVersion);
        w.WriteString("cipherSuite", report.PqcSession.CipherSuite);
        w.WriteString("keyExchangeGroup", report.PqcSession.KeyExchangeGroup);
        w.WriteString("signatureScheme", report.PqcSession.SignatureScheme);
        w.WriteEndObject();
        w.WriteStartArray("results");
        foreach (var r in report.Results)
        {
            var d = r.Distribution;
            w.WriteStartObject();
            w.WriteString("name", r.Name);
            w.WriteString("unit", r.Unit);
            w.WriteString("description", r.Description);
            w.WriteNumber("count", d.Count);
            w.WriteNumber("min", d.Min);
            w.WriteNumber("p50", d.P50);
            w.WriteNumber("p90", d.P90);
            w.WriteNumber("p99", d.P99);
            w.WriteNumber("max", d.Max);
            w.WriteNumber("mean", d.Mean);
            w.WriteNumber("stdDev", d.StdDev);
            w.WriteNumber("allocatedBytesPerIteration", r.AllocatedBytes);
            w.WriteEndObject();
        }

        w.WriteEndArray();
        w.WriteStartObject("process");
        w.WriteNumber("peakWorkingSetBytes", report.PeakWorkingSetBytes);
        w.WriteNumber("managedHeapBytes", report.ManagedHeapBytes);
        w.WriteStartArray("gcCollections");
        foreach (var c in report.GcCollections)
        {
            w.WriteNumberValue(c);
        }

        w.WriteEndArray();
        w.WriteNumber("elapsedSeconds", report.Elapsed.TotalSeconds);
        w.WriteEndObject();
        var n = report.ClientNodeStatistics;
        w.WriteStartObject("clientNodeStatistics");
        w.WriteNumber("punchesConsistent", n.PunchesConsistent);
        w.WriteNumber("punchesRandom", n.PunchesRandom);
        w.WriteNumber("punchesOpen", n.PunchesOpen);
        w.WriteNumber("relayAttempts", n.RelayAttempts);
        w.WriteNumber("relaySuccesses", n.RelaySuccesses);
        w.WriteNumber("relayAborts", n.RelayAborts);
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static string F(double value) => value.ToString(value >= 100 ? "F0" : "F2", CultureInfo.InvariantCulture);

    private static string Bytes(long bytes) => bytes switch
    {
        >= 1 << 20 => string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1 << 20):F1} MiB"),
        >= 1 << 10 => string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1 << 10):F1} KiB"),
        _ => string.Create(CultureInfo.InvariantCulture, $"{bytes} B"),
    };
}
