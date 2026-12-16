# IT.Network.Bench

Headless benchmark and diagnostics runner. It starts its own bootstrapper and two IT.Network nodes on loopback (an isolated network with no public bootstrap and no internet access) and measures:

| Scenario | What is timed |
|---|---|
| `raw.connect` | Connection setup plus a 1-byte round trip over the encrypted HyperDHT stream (classical, not PQC) |
| `raw.round-trip` | 64-byte echo on one open raw connection |
| `raw.throughput` | N MiB one way until the receiver acknowledged every byte |
| `pqc.connect` | The same on the adaptive session: mutually authenticated hybrid PQC TLS 1.3 over HyperDHT |
| `pqc.round-trip` | 64-byte echo on one open PQC session |
| `pqc.throughput` | N MiB one way over the PQC session |

For each scenario it reports count, min, p50, p90, p99, max, mean, standard deviation and managed bytes allocated per iteration (both peers, because they share the process; native memory is not included). It also reports peak working set, managed heap, GC collections, the negotiated session parameters, the connection path and the client node's punch and relay counters.

The numbers describe one machine and one run, with both peers in one process on loopback. They are not performance promises and do not predict results across real NATs or relays.

## Usage

Native assets for the current RID must be in `native/artifacts/<rid>` (see `native/README.md`).

```
dotnet run --project apps/IT.Network.Bench -c Release -- [--quick] [--json report.json]
```

| Option | Default | Meaning |
|---|---|---|
| `--connects N` | 20 | Connections per connect scenario |
| `--round-trips N` | 500 | Echoes per round-trip scenario |
| `--transfers N` | 5 | Transfers per throughput scenario |
| `--megabytes N` | 32 | MiB per transfer |
| `--quick` | | 3 / 50 / 2 / 4 (CI smoke run) |
| `--json FILE` | | Also write the report as JSON (format 1) |
| `--timeout S` | 600 | Abort after S seconds |

The Markdown report goes to stdout and progress goes to stderr. Exit codes: 0 success, 64 usage error, 70 failure, timeout or interruption (SIGINT/SIGTERM).

## Diagnostics export and redaction

The JSON report is the redacted diagnostics export. It contains only the OS description, architectures, RIDs, framework, CPU count, GC mode, package version, option values, session parameters (provider, protocol, cipher suite, key exchange group, signature scheme), path kind, distributions, process memory and GC counters, and node counters. It contains no keys, peer IDs, topics, certificates or addresses. Every identity is generated in memory for the run and discarded. For NAT diagnostics on real networks use `apps/IT.Network.NatProbe`, which redacts addresses.
