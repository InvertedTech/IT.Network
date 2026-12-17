# IT.Network

IT.Network is an open-source .NET 10 peer-to-peer networking stack. It provides HyperDHT discovery and hole punching
through the pinned [hyperdht-cpp](https://github.com/InvertedTech/hyperdht-cpp) fork, post-quantum hybrid (ML-KEM-1024 + P-384,
`SecP384r1MLKEM1024`) TLS 1.3 sessions over the DHT stream, stable peer identities, swarms, multiplexed channels, streams and RPC,
relays, and adaptive connectivity.

IT.Network is licensed under AGPL-3.0-or-later (copyright InvertedTech); the license text is included as `LICENSE.txt`.
Packages are published only by the [InvertedTech](https://www.nuget.org/profiles/InvertedTech) NuGet.org organization;
package IDs are `InvertedTech.*` and namespaces are `IT.*`. This is a **development build**; see the
[project status](https://github.com/InvertedTech/IT.Network/blob/main/docs/STATUS.md).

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
| `InvertedTech.HyperDHT.Native` | `IT.HyperDHT.Native` | C ABI bindings for the pinned hyperdht-cpp fork, safe lifetime wrappers and native assets |

## Native runtime identifiers

`InvertedTech.HyperDHT.Native` ships native assets for `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `linux-musl-x64`,
`linux-musl-arm64`, `osx-x64` and `osx-arm64`, but only for the RIDs that each build verified. The
[platform support matrix](https://github.com/InvertedTech/IT.Network/blob/main/docs/platforms.md) lists the verification
level of each RID. Android and iOS are not supported in 1.0.

On Windows, install the Microsoft Visual C++ 2015-2022 Redistributable (x64 or arm64); it is not bundled.

## Licenses

IT.Network's own code is licensed under the GNU Affero General Public License, version 3 or later. Software that
incorporates these packages must meet its terms, including offering the corresponding source to users who interact
with a modified version over a network. Third-party components and their licenses are listed in `THIRD-PARTY-NOTICES.md`, which is included in every package.
hyperdht-cpp is LGPL-3.0 and is shipped as a replaceable shared library.
