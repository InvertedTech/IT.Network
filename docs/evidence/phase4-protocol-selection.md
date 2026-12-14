# Phase 4 protocol selection evidence (2026-12-14)

Status: **owner decisions recorded 2026-12-14: P-384 hybrid (`SecP384r1MLKEM1024`), BouncyCastle C# TLS 1.3, two-tier rekey.** `docs/03-security.md` requires an established, reviewed implementation; we must not build a handshake from primitives.

## Requirements under test
- Mutual ML-DSA-87 authentication.
- ML-KEM-1024 hybrid key establishment (X25519 classical half *proposed*).
- Transcript binding to the peer ID, downgrade and replay resistance, key confirmation, fresh ephemeral keys, rekey, no 0-RTT.
- Windows, Linux and macOS; .NET 10; NativeAOT.

## Standards (from research agent, with sources; to be re-checked before freeze)
- **RFC 10024** (hybrid ECDHE-ML-KEM for TLS 1.3, Aug 2026):
  - `SecP384r1MLKEM1024` = 0x11ED is the only RFC hybrid that uses ML-KEM-1024.
  - X25519 is paired only with ML-KEM-768 (`X25519MLKEM768`).
  - The IANA TLS Supported Groups registry has **no X25519 + ML-KEM-1024 group**. `MLKEM1024X448` (0x11EF) exists, but only from an individual draft.
  - Sources: https://www.rfc-editor.org/rfc/rfc10024.html, https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv
- **ML-DSA in TLS 1.3:** draft-ietf-tls-mldsa-06 (Sep 2026), `mldsa87` = 0x0906. **Still a draft**, so the codepoint could change. https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html
- **Pure `MLKEM1024`:** draft-ietf-tls-mlkem. Not hybrid, so it does not meet the requirement.
- **TLS 1.3 rekeying:** KeyUpdate refreshes symmetric keys only, and TLS 1.3 has no renegotiation. A fresh hybrid establishment therefore needs a **new full handshake with resumption disabled**. https://docs.openssl.org/3.5/man3/SSL_key_update/
- **liboqs:** states it is not for production. PQXDH relies on classical authentication. PQ Noise, Rosenpass and PQ-WireGuard: no reviewed stream implementation found that meets both the identity and hybrid requirements.

## Executed probes (sources in `phase4-protocol-probes/`)
Environment:
- Windows 11 build 26300, .NET 10.0.16 (SDK 10.0.405).
- WSL Ubuntu 26.04.1, OpenSSL 3.5.5, .NET 10.0.16.
- BouncyCastle.Cryptography 2.7.0 (already the repo's pinned version).

| # | Probe | Platform | Result |
|---|---|---|---|
| 1 | `openssl-mldsa-groups.sh`: `openssl s_server`/`s_client`, mutual auth, ML-DSA-87 self-signed certs, `-sigalgs mldsa87` | WSL OpenSSL 3.5.5 | `SecP384r1MLKEM1024` OK (peer signature `mldsa87`, TLS_AES_256_GCM_SHA384). `MLKEM1024` OK. `X25519MLKEM768` OK. `X25519MLKEM1024`: **no such group** |
| 2 | `sslstreamprobe`: .NET `SslStream`, TLS 1.3, mutual auth, ML-DSA-87 certs from `CertificateRequest(MLDsa)` | Windows (SChannel) | **FAILED**: `Win32Exception: The function requested is not supported`. SChannel on this build does not do ML-DSA TLS authentication |
| 3 | Same | Linux (OpenSSL 3.5.5) | Mutual ML-DSA-87 handshake OK. .NET does not report the negotiated group |
| 4 | `sslstream-openssl-groups.sh`: .NET client against `s_server` restricted to groups | Linux | The default .NET client **does not offer** `SecP384r1MLKEM1024` (fails against a server offering only that group). It works only when forced through the process-wide `OPENSSL_CONF` `Groups=` setting; with that forced, a server offering only `X25519MLKEM768` correctly fails. .NET 10 has no per-connection group API |
| 5 | `bcprobe`: BC `TlsClientProtocol`/`TlsServerProtocol`, TLS 1.3 only, groups = {`SecP384r1MLKEM1024`}, signature algorithms = {`mldsa87`}, client cert required | Windows, JIT | Loopback OK: both sides negotiated group 0x11ED and saw the peer certificate |
| 6 | Same, NativeAOT `linux-x64` (5.0 MB, no AOT warnings) | WSL | Loopback OK (0x11ED) |
| 7 | BC (AOT) client → `openssl s_server` (only `SecP384r1MLKEM1024` + `mldsa87`, client cert required) | WSL | OK: group 0x11ED. The server received the client certificate; its verify warning is the expected self-signed notice, since chain validation is not used |
| 8 | `openssl s_client` → BC (AOT) server | WSL | OK: `Negotiated TLS1.3 group: SecP384r1MLKEM1024`, `Peer signature type: mldsa87`. The BC server saw the OpenSSL client certificate |
| 9 | `openssl s_client` offering only `X25519MLKEM768` → BC server | WSL | Rejected with `handshake_failure(40)`, as required: no downgrade to a weaker group |

**Probe failures and fixes:**
- The first BC-client→OpenSSL run reported `handshake_failure`. The cause was the script: `s_server` read EOF from `/dev/null` and exited before the slower probe connected ("0 server accepts"). Holding stdin open fixed it.
- A later script run hung in process cleanup. Every background server is now wrapped in `timeout`.

Not executed:
- macOS (no local machine).
- Windows NativeAOT (no local MSVC toolchain).
- linux-arm64 and win-arm64.
- A BC client against SChannel (not possible: SChannel lacks ML-DSA TLS).

## Candidate assessment
| Option | Fit | Main risks |
|---|---|---|
| **A. TLS 1.3 via BouncyCastle C# 2.7.0** (managed, MIT, already a dependency) | All required algorithms work in-process on Windows and Linux, including NativeAOT linux-x64. Interoperates with OpenSSL in both directions. One code path on every OS. Works over any `Stream` | The independent review evidence covers BC in general, not its new TLS PQC code; that needs our own review and testing. The ML-DSA TLS codepoint is still a draft. AOT on macOS, Windows and arm64 is not yet run |
| **B. TLS 1.3 via bundled OpenSSL 3.5 LTS** (Apache-2.0) through our own P/Invoke and memory BIOs | Most mature and widely reviewed TLS stack. Same algorithms verified (probe 1) | Large native build and packaging burden on 5 RIDs (we would ship our own libssl on Windows and macOS). New native interop surface, which must use real headers. FIPS validation does not carry over to our build |
| **C. Platform `SslStream`** | Linux works only with a process-wide config hack | **Not viable**: Windows SChannel rejects ML-DSA TLS (probe 2), there is no per-connection group control (probe 4), and macOS is unverified |
| D. Noise/WireGuard/PQXDH family | No reviewed implementation meeting the requirements was found | Would require constructing a protocol, which is forbidden |

## Decisions needed (owner)
1. Classical half of the hybrid: **P-384** (`SecP384r1MLKEM1024`, RFC 10024) instead of the proposed X25519, which has no standard ML-KEM-1024 pairing.
2. Implementation: A, B, or stop Phase 4.
3. Rekey model: TLS 1.3 KeyUpdate for symmetric rekeying, plus a **new full handshake** (resumption disabled) for periodic fresh hybrid establishment, carried under one logical stream by our session layer.
