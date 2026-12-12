# Architecture
## Repository
Single IT.Network monorepo, independently versioned and published NuGet packages; separate InvertedTech fork of hyperdht-cpp pinned as native/hyperdht-cpp Git submodule. Scaffold a .NET 10 solution, src/, apps/, tests/, native/, docs/, .github/workflows/. Use central dependency management and shared build settings (proposed implementation conventions).

| Project | Responsibility |
|---|---|
| IT.HyperDHT.Native | Complete low-level C ABI bindings and safe lifetime wrappers; native assets |
| IT.HyperDHT | Idiomatic managed raw DHT transport, streams and discovery |
| IT.Cryptography | Algorithm suite registry and pluggable primitive providers |
| IT.Identity | PQC identity, delegation, recovery and encrypted files |
| IT.Network.Abstractions | Transport-independent interfaces |
| IT.Network.Security | Mandatory authenticated hybrid secure sessions |
| IT.Network.Discovery | Pluggable peer resolution |
| IT.Network.Swarm | Automatic peer management |
| IT.Network.Multiplexing | Channels, RPC and streaming |
| IT.Network | Composition, connection orchestration, migration and recovery |
| IT.Network.TestHarness | Avalonia desktop application |
| IT.HyperDHT.Bootstrap | Standalone Docker-compatible bootstrap service |
| IT.Network.Relay | Standalone Docker-compatible relay service |

Dependency direction: Native <- HyperDHT; Abstractions defines transport contracts; HyperDHT implements them; Cryptography <- Identity; Security consumes Identity, Cryptography and Abstractions; Discovery consumes identity verification and transport discovery; Swarm consumes discovery and authenticated connections; Multiplexing operates on authenticated sessions; Network composes these layers. Avoid cycles. Raw transport is the only legacy interoperability surface; high-level connections always require PQC. Discovery may use raw DHT without treating discovery as authentication. Keep storage/content encryption, CMS integration and application authorization outside the network stack.

Target desktop/server Windows, Linux glibc, macOS x64/ARM64, Alpine musl x64/ARM64; Android and iOS later. Validate actual supported RID/architecture combinations; do not claim unsupported builds. Native AOT compatibility is a goal and test gate. Consumers need no Node.js, compiler, CMake or manually installed native library. Public API naming and exact project references may be refined without changing boundaries.
