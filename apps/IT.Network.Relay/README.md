# IT.Network.Relay

A standalone blind relay for HyperDHT peers that cannot connect directly (both behind restrictive NATs, or
holepunching disabled). It is built on `IT.HyperDHT` (`HyperDhtNode.StartRelayAsync`), which wraps the
`hyperdht_relay_*` C API from the IT.Network fork of hyperdht-cpp. That C API implements the blind-relay protocol
used by JS hyperdht (`relayThrough`), so JS and .NET peers can use the same relay.

Status: Phase 7 development build. Images are not published.

## What the relay can and cannot see

Peers pair through the relay with a token, and the relay then forwards their UDX packets. The Noise/secret-stream
session between the two peers is end to end, so the relay **cannot read or alter payload**: a modified packet fails
authentication at the peer.

The relay **does see**:
- the public keys of both peers (they open relay sessions under those keys);
- their IP addresses and ports;
- when they connect and for how long;
- how many bytes they exchange.

Treat the relay operator as able to build a contact graph of its users. Run your own relay, or use one you trust,
when that metadata matters. Its logs record counts only. Peer keys are logged as an 8-hex-character prefix when a
session is refused.

## Configuration

| Option | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `--network private\|public` | `ITNET_RELAY_NETWORK` | `private` | Which DHT to join. |
| `--bootstrap <list>` | `ITNET_RELAY_BOOTSTRAP` | required for `private` | Comma-separated dotted-quad `host:port` bootstrap nodes; not allowed for `public`. |
| `--bind <ipv4>` | `ITNET_RELAY_BIND` | all interfaces | Bind address. |
| `--port <port>` | `ITNET_RELAY_PORT` | `49738` | UDP port (`0` for ephemeral). |
| `--key-file <path>` | `ITNET_RELAY_KEY_FILE` | `/data/relay.key` | Encrypted relay key. |
| `--passphrase-file <path>` | `ITNET_RELAY_PASSPHRASE_FILE` | `/run/secrets/itnet-relay-passphrase` | Key passphrase (16–1024 bytes; one trailing newline is ignored). |
| `--health-file <path>` | `ITNET_RELAY_HEALTH_FILE` | `/tmp/itnet-relay.health` | Heartbeat file. |
| `--stats-interval <s>` | `ITNET_RELAY_STATS_INTERVAL` | `60` | Seconds between statistics log lines. |
| `--log-format simple\|json` | `ITNET_RELAY_LOG_FORMAT` | `simple` (`json` in the image) | Console log format. |

Command-line options override environment variables.

### Limits

Every limit is enforced by the native relay on its event loop.

| Option | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `--max-sessions` | `ITNET_RELAY_MAX_SESSIONS` | `1024` | Concurrent client sessions. |
| `--max-sessions-per-key` | `ITNET_RELAY_MAX_SESSIONS_PER_KEY` | `8` | Concurrent sessions per client key. |
| `--max-pairs` | `ITNET_RELAY_MAX_PAIRS` | `512` | Relayed pairs. |
| `--max-pairs-per-key` | `ITNET_RELAY_MAX_PAIRS_PER_KEY` | `16` | Pending plus active pairs per client key. |
| `--max-pending` | `ITNET_RELAY_MAX_PENDING` | `1024` | Unmatched pair requests. |
| `--pairing-timeout <s>` | `ITNET_RELAY_PAIRING_TIMEOUT` | `15` | Lifetime of an unmatched request. |
| `--idle-timeout <s>` | `ITNET_RELAY_IDLE_TIMEOUT` | `60` | A pair with no traffic for this long is closed. |
| `--ban <s>` | `ITNET_RELAY_BAN` | `60` | Temporary ban length after a rate-cap violation. |
| `--max-pair-rate <bytes/s>` | `ITNET_RELAY_MAX_PAIR_RATE` | unlimited | Per-pair cap with a 4 s burst. Exceeding it closes the pair and bans the heavier sender. |
| `--max-relay-rate <bytes/s>` | `ITNET_RELAY_MAX_RELAY_RATE` | unlimited | Relay-wide cap. While it is exceeded the relay is `saturated` and refuses new pairs. |

Requests over a limit are refused. The relay never queues beyond a limit, and refused peers fall back to their own
timeouts.

### Rate caps measure rather than shape

The rate caps measure traffic once per tick (at most every second, and at least four times per idle timeout).
Bytes are also counted when a pair closes. A pair over its cap is **terminated**. It is not throttled.

## Commands and exit codes

- `--init-key` creates a new key file and prints the relay public key. It refuses to overwrite an existing file.
- `--print-public-key` prints the public key of the existing file.
- `--healthcheck` exits 0 if a running instance's heartbeat is fresh (no older than 30 s), else 1.
- No command runs the relay. It fails if the key file is missing; it never generates a key silently.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Success, or a clean shutdown on SIGTERM/SIGINT. |
| `1` | Unhealthy (`--healthcheck`). |
| `64` | Usage error. |
| `66` | Key file or passphrase file missing, unreadable, malformed, or the wrong passphrase. |
| `70` | Runtime failure, for example the port is in use or the native library is missing. |

Every 10 s the service queries the node and the relay statistics through the native event loop, then atomically
rewrites the heartbeat file. The file is one line:
`<unix-ms> online=… port=… sessions=… activePairs=… pairsTotal=… bytesRelayed=… saturated=…`.
A hung loop stops the heartbeat, so the health check fails. On shutdown the heartbeat file is deleted.

## The relay key

Peers name the relay by its public key (`RelayThrough` in .NET, `relayThrough` in JS), so the key must survive
restarts. It is stored as an `IT.Identity` encrypted key file:
- the format is `EncryptedKeyFile`, with content type `it.network.relay-seed`;
- the key is derived from the passphrase with Argon2id at 64 MiB;
- the file is sealed with AES-256-GCM;
- the file mode is `0600`.

Only the 32-byte seed is stored. Keep the passphrase in a secret store (a Docker or Kubernetes secret, for example),
not in an environment variable or on the command line.

```sh
docker volume create itnet-relay-data
printf '%s\n' "$(openssl rand -base64 32)" > relay-passphrase.txt   # store it in your secret manager
# Compose or swarm secrets mount the file at /run/secrets/itnet-relay-passphrase.
docker run --rm -v itnet-relay-data:/data \
  -v "$PWD/relay-passphrase.txt:/run/secrets/itnet-relay-passphrase:ro" itnet-relay --init-key
```

Rotating the key means running `--init-key` against a new file and telling peers the new public key. A relay key is
not an IT.Network identity key: it grants nothing except relaying under that name.

## Network requirement

Peers must reach the relay's UDP port. The relay is an ordinary HyperDHT server: it announces itself on the DHT
under its public key, and peers look it up there. Run it where it is not firewalled, either with host networking on a
host with a public address, or with the UDP port published 1:1. If the relay is itself behind a restrictive NAT,
peers that need it probably cannot reach it.

## Build and test

```sh
git submodule update --init --recursive   # LF checkout required (the Dockerfile rejects CRLF)
docker build --platform linux/amd64 -f apps/IT.Network.Relay/Dockerfile -t itnet-relay .
native/docker-relay-test.sh               # also run in CI (native linux-x64 job)
```

The image follows the bootstrap image:
- three stages, with every base image pinned by digest;
- runs as the non-root `app` user, with a `/data` volume;
- exposes `49738/udp`;
- defines a `HEALTHCHECK` that runs `--healthcheck`.

`native/docker-relay-test.sh` checks the following:
- the usage-error (64) and missing-passphrase (66) exit codes;
- non-root execution, no compiler and no SDK;
- `--init-key` into a volume, refusal to overwrite, and the key file's `0600` mode;
- the healthcheck.

It then starts a pinned JS hyperdht 6.37.0 server, with holepunching disabled and `relayThrough` set to the relay,
and a 6.29.1 client with `relayThrough`. They exchange a verified 256 KiB echo. The relay's heartbeat must show the
pair and at least 2 × 256 KiB forwarded. Finally the test checks that the key survives a restart and that SIGTERM
exits 0.

The in-process tests are `tests/IT.Network.Relay.Tests` and `tests/IT.HyperDHT.Tests/RelayTests.cs`.
