# Phase 4 BouncyCastle TLS 1.3 review evidence

Status: **implementation review of the selected provider, recorded for the Phase 4 gate.** This is a source review of the pinned dependency plus our own executed tests. It is not an independent third-party cryptographic audit.

## Reviewed versions
| Item | Version / codepoint | Source |
|---|---|---|
| TLS | 1.3 only (RFC 8446). TLS 1.2 and below refused | `PqTlsPeers.cs` `GetSupportedVersions` |
| Hybrid key establishment | `SecP384r1MLKEM1024` = 0x11ED (RFC 10024) | https://www.rfc-editor.org/rfc/rfc10024.html |
| Peer authentication | `mldsa87` = 0x0906 (draft-ietf-tls-mldsa-06, **draft codepoint**) | https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-06.html |
| Cipher suite | `TLS_AES_256_GCM_SHA384` | RFC 8446 |
| ALPN | `itnet/1` | this repository |
| Provider | BouncyCastle.Cryptography 2.7.0, tag `release-2.7.0`, commit `4007498b13582d90ee1eda5d9920c324428b98b3` | https://github.com/bcgit/bc-csharp |
| Interop oracle | OpenSSL 3.5.5 (27 Jan 2026), WSL Ubuntu 26.04.1 | `tests/IT.Network.Security.Tests/OpenSslInteropTests.cs` |

## Source review findings (BC `release-2.7.0`)
| Area | Verdict | Finding | Our handling |
|---|---|---|---|
| Hybrid key share | OK | P-384 share first, then ML-KEM-1024 (97 + 1568 = 1665 bytes); shared secret 48 + 32 = 80 bytes. Exact length checks, EC point validation, ML-KEM encapsulation-key modulus check, fresh ephemerals per handshake (`TlsHybridAgreement.cs:24-44`, `MLKemPublicKeyParameters.cs:31-48`) | Only 0x11ED offered and accepted; tested against OpenSSL and in-process peers |
| ML-DSA CertificateVerify | OK, with a concern | Pure ML-DSA, empty context, verified against the leaf key before Finished; the scheme must have been offered (`TlsUtilities.cs:2345-2407`). **Concern:** pinning and mandatory client authentication depend on application callbacks; BC's default server `CertificateRequest` is null (`AbstractTlsServer.cs:633-639`) | Server always requests a certificate; both sides map the leaf key to a `PeerId` and enforce trust/pin before completion; missing certificate, wrong identity and untrusted identity tests |
| Downgrade / HelloRetryRequest | OK | Version checks, TLS 1.3 downgrade sentinel, HRR group validity; `handshake_failure` when no common group | Tests: OpenSSL client offering `X25519MLKEM768`, classical `X25519:secp384r1`, or `-tls1_2` is rejected; OpenSSL server without 0x11ED is rejected |
| Resumption / 0-RTT | OK, partially verified | The TLS 1.3 server never sends NewSessionTicket; the default external PSK is null; early-data sending is unimplemented in BC. Not fully verified: handling of every malformed `early_data` extension | `GetExternalPsks()`/`GetExternalPsk()` explicitly return null (defense in depth); OpenSSL `-msg` trace confirms no NewSessionTicket |
| Key schedule / KeyUpdate | OK, with a concern | HKDF-SHA384; old traffic secret destroyed after update. BC auto-sends KeyUpdate at write sequence >= 2^20, well under the RFC 8446 section 5.5 limit. **Concern:** `Send13KeyUpdate` does not take the record-write lock | All KeyUpdate sends happen under the session's `_sync` lock with writes; policy rekey by bytes and interval; KeyUpdate interop with OpenSSL in both directions |
| Resource limits | Concern, mitigated | Handshake message cap 32 KiB; no cap on consecutive empty records or warning alerts; `OfferInput` and `ByteQueue` can grow | Offers are chunked at 17 KiB and made only when no plaintext is pending; `MaxControlBytes` (64 KiB minimum) bounds buffered non-application data; handshake timeout; admission limits (`HandshakeLimits`) |
| Advisories | OK | CVE-2024-30171, CVE-2024-29857, CVE-2024-30172 fixed in 2.3.1; OSV lists none for 2.7.0 | Package pinned to 2.7.0 with lock files |

## Known leakage and limits
- TLS 1.3 encrypts certificates, but the responder's certificate (and therefore identity) is revealed to any active initiator that completes the key exchange. The initiator's certificate is revealed only to a responder that requested it.
- Traffic length and timing are not hidden.
- `mldsa87` is a draft codepoint; a change before RFC publication would need a coordinated protocol version bump.
- Tier-2 rekey (a fresh hybrid handshake for a long-lived logical stream) is **not implemented**; see `docs/STATUS.md` Phase 4 open questions.

## Executed evidence
See `docs/STATUS.md` Phase 4, increment 2, for the commands, platforms and results.
