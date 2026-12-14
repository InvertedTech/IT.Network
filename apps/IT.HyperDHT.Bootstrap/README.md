# IT.HyperDHT.Bootstrap

A standalone HyperDHT bootstrap node for private HyperDHT networks, built on `IT.HyperDHT`
(`HyperDhtNode.CreateBootstrapperAsync`). It is the first node peers contact; it does not relay application data.

Status: Phase 2 development build. Images are not published and the original-code license is an open owner gate
(docs/STATUS.md).

## Configuration

| Option | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `--host <ipv4>` | `ITNET_BOOTSTRAP_HOST` | required | IPv4 address peers use to reach this node. |
| `--port <port>` | `ITNET_BOOTSTRAP_PORT` | `49737` | UDP port. |
| `--health-file <path>` | `ITNET_BOOTSTRAP_HEALTH_FILE` | `/tmp/itnet-bootstrap.health` | Heartbeat file. |
| `--log-format simple\|json` | `ITNET_BOOTSTRAP_LOG_FORMAT` | `simple` (`json` in the image) | Console log format. |
| `--healthcheck` | | | Exit 0 if a running instance's heartbeat is fresh (≤30 s), else 1. |

Command-line options override environment variables. `--host` must be a concrete dotted-quad IPv4 address
(no hostnames, no `0.0.0.0`).

Exit codes: `0` clean shutdown (SIGTERM/SIGINT), `1` unhealthy (`--healthcheck`), `64` usage error,
`70` runtime failure (for example the port is in use or the native library is missing).

Every 10 s the service queries the node through the native event loop and atomically rewrites the heartbeat file.
A hung loop therefore stops the heartbeat and the health check fails.

## Network requirement: advertised address and bind address

The node derives its DHT node id from `--host:--port`, and peers must reach it at exactly that address. By default it
also binds `--host`, which therefore has to be assigned to the machine or container. When the advertised address is not
local (behind 1:1 NAT: a cloud VM's public IP, or a port published through Docker's NAT), pass `--bind` (for example
`0.0.0.0` or the private address) so that the node binds that address while still advertising `--host`. This matches
JS dht-rpc, which binds `0.0.0.0` and uses the host only for its id; the `--bind` support comes from an IT.Network fork
patch (native/patches.md).

Container layouts:

- **Host networking** (Linux): `docker run --network host itnet-bootstrap --host <public-ipv4>` when the host owns the
  public address, or add `--bind 0.0.0.0` when the host sits behind 1:1 NAT (for example a cloud VM).
- **User-defined bridge with a fixed IP** that peers reach directly (same bridge, or routed without NAT):

  ```sh
  docker network create --subnet 10.231.37.0/24 itnet
  docker run -d --name bootstrap --network itnet --ip 10.231.37.10 itnet-bootstrap --host 10.231.37.10
  ```

- **Published port** (`-p 49737:49737/udp`): `--host <host-public-ipv4> --bind 0.0.0.0`. The container and host ports
  must be identical because the id is derived from the advertised port. This layout is not yet tested.

## Build and test

```sh
git submodule update --init --recursive   # LF checkout required (the Dockerfile rejects CRLF)
docker build --platform linux/amd64 -f apps/IT.HyperDHT.Bootstrap/Dockerfile -t itnet-bootstrap .
native/docker-bootstrap-test.sh           # also run in CI (native linux-x64 job)
```

The image:
- is built in three stages: native build from the pinned fork, SDK publish with locked restore, then
  `dotnet/runtime`;
- pins every base image by digest;
- runs as the non-root `app` user;
- exposes `49737/udp`;
- defines a Docker `HEALTHCHECK` that runs `--healthcheck`.

`native/docker-bootstrap-test.sh` runs the image on a user-defined bridge. It checks the usage-error exit code,
non-root execution, and that the runtime image has no compiler or SDK. It waits for the healthcheck to report healthy.
It then has two pinned JS hyperdht peers, 6.37.0 as server and 6.29.1 as client, find each other only through the
bootstrap and exchange a verified 64 KiB echo. Finally it checks that SIGTERM shuts the node down with exit code 0.
