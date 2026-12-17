# Third-party notices

IT.Network itself is Copyright (c) 2026 InvertedTech and licensed under AGPL-3.0-or-later (`LICENSE`, shipped in every
package as `LICENSE.txt`). IT.Network packages also contain or depend on the following third-party components. Full license texts are shipped in the
`InvertedTech.HyperDHT.Native` package under `licenses/` (copied at pack time from the pinned sources) and are available at the
source locations below.

## Bundled in `InvertedTech.HyperDHT.Native` (native assets under `runtimes/<rid>/native/`)

| Component | Version / commit | License | Source | Linkage |
| --- | --- | --- | --- | --- |
| hyperdht-cpp (InvertedTech fork, branch `itnet`) | `ce347229381eab6510759c7d5eca6c1bb55c5083` | LGPL-3.0 | https://github.com/InvertedTech/hyperdht-cpp | Shared library `hyperdht` (`hyperdht.dll`, `libhyperdht.so`, `libhyperdht.dylib`) |
| libudx | `759bf7641347f65a1896d4bc4c3b1606a459f466` | Apache-2.0 (with `NOTICE`) | https://github.com/holepunchto/libudx | Statically linked into `hyperdht` |
| libsodium | 1.0.22-RELEASE (`77e1ce5d6dee871c49ef211222ba18ef0c486bda`) | ISC | https://github.com/jedisct1/libsodium | Statically linked into `hyperdht`; no `sodium_*` symbols are exported |
| libuv | v1.51.0 (`5152db2cbfeb5582e9c27c5ea1dba2cd9e10759b`) | MIT (code; CC-BY-4.0 docs not shipped) | https://github.com/libuv/libuv | Separate shared library `uv` (`uv.dll`, `libuv.so.1`, `libuv.1.dylib`) |

The `licenses/` folder contains `hyperdht-cpp-LGPL-3.0.txt`, `GPL-3.0.txt` (incorporated by reference by the LGPL-3.0),
`libudx-Apache-2.0.txt`, `libudx-NOTICE.txt`, `libsodium-ISC.txt`, `libuv-MIT.txt` and `libuv-LICENSE-extra.txt`.

### LGPL-3.0 (hyperdht-cpp)

hyperdht-cpp is used as a shared library that is loaded at run time through `NativeLibrary`, so you may replace it with a
modified, interface-compatible build: put your own `hyperdht` library in place of the packaged one, either in the
application directory or under `runtimes/<rid>/native/`. The corresponding source for every packaged build is the
fork commit above, built with `native/build-linux.sh`, `native/build-macos.sh` or `native/build-windows.ps1` from the
IT.Network commit recorded in the package metadata (`repository commit`). The C# bindings in
`src/IT.HyperDHT.Native/Generated` are generated from the LGPL-3.0 header `include/hyperdht/hyperdht.h` with
ClangSharpPInvokeGenerator (MIT).

Static linking, such as the iOS distribution model, is **not** provided. It has different LGPL-3.0 obligations
(relinkable object files) and is an open owner decision (docs/STATUS.md).

### Apache-2.0 NOTICE (libudx)

```
Copyright 2021 Holepunch Inc

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

## Embedded in `InvertedTech.Identity`

- The BIP-39 English wordlist (MIT), copied unmodified. See `src/IT.Identity/Bip39/NOTICE.md` for the source, the
  SHA-256 hash and the license text.

## NuGet dependencies (not redistributed; restored from nuget.org)

| Package | Version | License |
| --- | --- | --- |
| BouncyCastle.Cryptography | 2.7.0 | MIT |
| Microsoft.Extensions.DependencyInjection.Abstractions | 10.0.16 | MIT |
| Microsoft.Extensions.Logging.Abstractions | 10.0.16 | MIT |

## Platform runtime requirements (not redistributed)

- **Windows**: `hyperdht.dll` and `uv.dll` link the Microsoft Visual C++ runtime dynamically (`VCRUNTIME140`,
  `VCRUNTIME140_1`, `MSVCP140`). The Visual C++ Redistributable must be installed until the open VC++ runtime decision
  in docs/STATUS.md is resolved.
- **Linux**: `libhyperdht.so` requires `libstdc++` and `libgcc_s`. These are present in the official .NET runtime images,
  including the Alpine images.
