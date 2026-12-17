# IT.Network

IT.Network is a free, open-source .NET 10 peer-to-peer networking stack. It provides:

- HyperDHT discovery and hole punching through the pinned [hyperdht-cpp](https://github.com/InvertedTech/hyperdht-cpp) fork (`native/hyperdht-cpp`);
- mandatory authenticated hybrid post-quantum TLS 1.3 sessions (`SecP384r1MLKEM1024`: ML-KEM-1024 + P-384, mutual ML-DSA-87 authentication) over the DHT stream;
- stable peer identities with device delegation and recovery;
- discovery with signed contact records, swarms, blind relays and adaptive connectivity;
- multiplexed channels, streams and RPC (Protomux-compatible framing).

Production code is .NET only. Node.js is used only as an interoperability test oracle (`tests/interop`).

> **Development status.** Phases 1-7 have passed. Phase 8 (production readiness) is in progress: the pre-1.0 assurance work (fuzzing, sanitizers, Windows CFG) is done, and it is waiting on release approval and the first development release. Nothing has been published. See [docs/STATUS.md](docs/STATUS.md).

## Packages

| Package | Namespace and assembly | Contents |
| --- | --- | --- |
| `InvertedTech.Network` | `IT.Network` | Composition, connection orchestration, migration and recovery |
| `InvertedTech.Network.Multiplexing` | `IT.Network.Multiplexing` | Channels, RPC and streaming over authenticated secure sessions |
| `InvertedTech.Network.Swarm` | `IT.Network.Swarm` | Automatic peer management over authenticated connections |
| `InvertedTech.Network.Discovery` | `IT.Network.Discovery` | Pluggable peer resolution and signed contact records (discovery is not authentication) |
| `InvertedTech.Network.Security` | `IT.Network.Security` | Mandatory authenticated hybrid post-quantum secure sessions |
| `InvertedTech.Network.Abstractions` | `IT.Network.Abstractions` | Transport-independent networking contracts |
| `InvertedTech.Identity` | `IT.Identity` | Post-quantum identity, device delegation, recovery and encrypted key files |
| `InvertedTech.Cryptography` | `IT.Cryptography` | Algorithm suite registry and pluggable cryptographic primitive providers |
| `InvertedTech.HyperDHT` | `IT.HyperDHT` | Managed raw HyperDHT transport, streams and discovery (classical encryption only) |
| `InvertedTech.HyperDHT.Native` | `IT.HyperDHT.Native` | C ABI bindings for hyperdht-cpp, safe lifetime wrappers and native assets |

Package IDs are `InvertedTech.*` (owned by the [InvertedTech](https://www.nuget.org/profiles/InvertedTech) NuGet.org organization); namespaces and assemblies are `IT.*`. Install the top-level package with `dotnet add package InvertedTech.Network` once a release is published. Packages under any other prefix that claim to be IT.Network are not ours.

Supported runtime identifiers, CI levels and minimum OS requirements are in [docs/platforms.md](docs/platforms.md).

## Quick start

This is the clean-consumer test (`tests/consumer/Program.cs`), shortened. It creates an isolated loopback network and opens an authenticated post-quantum session between two nodes.

```csharp
using IT.HyperDHT;
using IT.HyperDHT.Native;
using IT.Identity;
using IT.Network.Connectivity;
using IT.Network.Security.Tls;

var load = HyperDhtNativeLibrary.TryLoad();
if (!load.IsLoaded) throw new InvalidOperationException(load.FailureReason);

await using var bootstrapper = await HyperDhtNode.CreateBootstrapperAsync(bootstrapEndPoint, cancellationToken: ct);
var options = new HyperDhtNodeOptions { BindAddress = IPAddress.Loopback };
options.BootstrapNodes.Add(bootstrapEndPoint);
await using var serverNode = await HyperDhtNode.CreateAsync(options, cancellationToken: ct);
await using var clientNode = await HyperDhtNode.CreateAsync(options, cancellationToken: ct);
await serverNode.WaitForBootstrappedAsync(ct);
await clientNode.WaitForBootstrappedAsync(ct);

var provider = new TlsSecureSessionProvider();
using var serverIdentity = IdentityKey.Generate();
using var serverKey = HyperDhtKeyPair.Generate();
await using var listener = await AdaptiveListener.StartAsync(
    serverNode, serverKey, provider, serverIdentity, new AdaptiveListenerOptions(), cancellationToken: ct);

using var clientIdentity = IdentityKey.Generate();
using var clientKey = HyperDhtKeyPair.Generate();
var connector = new AdaptiveConnector(clientNode, clientKey, provider, clientIdentity, new AdaptiveConnectionOptions());

var accept = listener.AcceptAsync(ct);
// The client pins the server's peer ID; a different identity fails the handshake.
await using var connection = await connector.ConnectAsync(serverKey.PublicKey, serverIdentity.PeerId, ct);
await using var session = await accept;

await connection.Session.WriteAsync("hello"u8.ToArray(), ct);
```

Nodes default to `HyperDhtNetwork.Private`: they only contact the bootstrap nodes you configure (none means fully isolated), and the public Holepunch DHT is used only with `Network = HyperDhtNetwork.Public`. Private networks can run `apps/IT.HyperDHT.Bootstrap`.

## Building and testing

Requirements: the .NET SDK pinned in `global.json`. The native library additionally needs the toolchains listed in [native/README.md](native/README.md).

```sh
git clone --recurse-submodules https://github.com/InvertedTech/IT.Network.git
cd IT.Network
dotnet build IT.Network.slnx -c Release
dotnet test --solution IT.Network.slnx -c Release
```

Without native assets the native-dependent tests are skipped. To build the native library and run every native suite with skips turned into failures (`ITNET_REQUIRE_NATIVE=1`):

- Linux: `native/verify-linux.sh` (linux-x64), `native/verify-unix.sh` (linux-arm64, macOS), `native/verify-musl.sh` (Alpine container);
- Windows: `native/build-windows.ps1 -Verify`.

`native/pack.sh` builds a local package feed and validates it, and `native/consumer-test.sh` / `native/consumer-test.ps1` run the clean-consumer test against that feed.

## Applications

| App | Purpose |
| --- | --- | --- |
| [apps/IT.HyperDHT.Bootstrap](apps/IT.HyperDHT.Bootstrap/README.md) | Bootstrap node for private HyperDHT networks |
| [apps/IT.Network.Relay](apps/IT.Network.Relay/README.md) | Blind relay for peers that cannot connect directly |
| [apps/IT.Network.NatProbe](apps/IT.Network.NatProbe/README.md) | NAT traversal measurement tool |
| [apps/IT.Network.Bench](apps/IT.Network.Bench/README.md) | Loopback benchmark and diagnostics |
| [apps/IT.Network.TestHarness](apps/IT.Network.TestHarness) | Multi-node test harness |

## Documentation

| Document | Contents |
| --- | --- | --- |
| [docs/01-architecture.md](docs/01-architecture.md) to [docs/06-release.md](docs/06-release.md) | Requirements: architecture, transport, security, networking, harness, release |
| [docs/phases](docs/phases) | Phase instructions and acceptance gates |
| [docs/STATUS.md](docs/STATUS.md) | Status, test evidence, decisions and open owner questions |
| [docs/platforms.md](docs/platforms.md) | Platform support matrix |
| [docs/evidence](docs/evidence) | Audits, protocol selection, test vectors and the security regression report |
| [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) | Third-party components and licenses |

API reference: every package ships XML documentation (`GenerateDocumentationFile` in `Directory.Build.props`) and SourceLink, so IDEs show the documentation and source of the published commit. No hosted API site exists yet.

## License

Copyright (c) 2026 InvertedTech. IT.Network is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version ([LICENSE](LICENSE), SPDX `AGPL-3.0-or-later`). Every package carries the license expression and the full text as `LICENSE.txt`.

The AGPL applies to software that incorporates these libraries: if you distribute it, or let users interact with a modified version over a network, you must offer them the corresponding source under the AGPL. Third-party components keep their own licenses (`THIRD-PARTY-NOTICES.md`): hyperdht-cpp is LGPL-3.0 and is shipped as a replaceable shared library.

## Security

Do not report vulnerabilities in public issues. Until a security policy is published, contact the repository owners privately through GitHub.