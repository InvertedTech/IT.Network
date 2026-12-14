# IT.Network.NatProbe

A headless CLI that measures whether two HyperDHT peers can connect across real networks (NAT, CGNAT, firewalls), and which path they used. It is a test tool, not a product feature. The results feed the Phase 2 NAT gate in `docs/STATUS.md`.

```
IT.Network.NatProbe listen  (--bootstrap <ip:port>[,...] | --public) [options]
IT.Network.NatProbe connect (--bootstrap <ip:port>[,...] | --public) --key <hex> [options]
```

- `listen` prints a `listening` event with the server public key, then echoes each connection.
- `connect` dials that key. It measures connect time and RTT pings, then sends `--bytes` of random data and checks the echo with SHA-256.
- `--bootstrap` takes IPv4 literals only (no DNS). For example, use several bootstrap instances on one test VM.
- `--public` uses the public HyperDHT network. Use it only when you accept contacting third-party nodes.
- Run with no arguments for every option.

The output is one JSON object per line. Peer and public addresses print only as a class plus a port (for example `public:49737` or `cgnat:51000`). Pass `--show-ips` only for private debugging, and do not paste that output into issues.

The `path` field comes from the native punch/relay counters: `open`, `holepunch-consistent`, `holepunch-random` or `relay`. It is `unclassified` when no counter moved (for example a direct LAN connection). hyperdht-cpp exposes no NAT-type getter.

Exit codes: 0 success, 2 probe failed (the `result` event names the stage and native error), 64 usage, 70 internal error.

The native assets (`hyperdht` and `uv`) must be next to the executable or resolvable. See `native/README.md`.
