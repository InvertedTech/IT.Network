# Phase 7 evidence: resumption feasibility (BouncyCastle 2.7.0)

Owner decision 2026-12-15 (Phase 7, question 4 = C): resume with TLS 1.3 PSK and a fresh hybrid key exchange
(`psk_dhe_ke`), with single-use tickets that expire after 5 minutes and are bound to the authenticated peer ID. The
decision was conditional on this check.

## Source review (bcgit/bc-csharp tag `release-2.7.0`, crypto/src/tls)
- `TlsClientProtocol.Receive13NewSessionTicket`: parses and discards NewSessionTicket ("TODO[tls13] Do something more than just ignore them").
- `TlsServerProtocol`: "NOTE: Currently no server support for session resumption", "TODO[tls13] Abbreviated handshakes (PSK resumption)".
- `TlsUtilities.SelectPreSharedKey`: external PSKs are supported; `serverSupportedModes = { psk_dhe_ke }`, so
  `TlsServer.GetExternalPsk` is called only when the client offers `psk_dhe_ke`. Binder is checked with
  `Arrays.FixedTimeEquals` and a mismatch aborts with `decrypt_error`.
- `TlsServerProtocol` (around line 1455): with a selected PSK no CertificateRequest, Certificate or CertificateVerify is sent.

So standard ticket resumption via NewSessionTicket is **not** available. External PSKs in `psk_dhe_ke` are.

## Spike (session files `pskspike`, BouncyCastle.Cryptography 2.7.0, .NET 10, Windows)
A client and server limited to TLS 1.3, `SecP384r1MLKEM1024`, `TLS_AES_256_GCM_SHA384` and an external 48-byte PSK
(`tls13_hkdf_sha384`, `psk_dhe_ke` only):
```
matchingKey=True done client=True server=True selectedPsk=True group=SecP384r1MLKEM1024 suite=4866 serverCertSeen=False exporterEqual=True psk_used_server=True
matchingKey=False FAILED: TlsFatalAlert decrypt_error(51); Invalid PSK binder
```

## Resulting design (implemented in IT.Network.Security)
- The responder issues a ticket over an established session: 1-byte version, 32 random identity bytes, 48 random key
  bytes, 32-bit lifetime (seconds). The key is random, not derived from session secrets, so no key schedule is invented;
  it is an RFC 8446 external PSK provisioned over an authenticated PQC channel.
- `ResumptionTicketStore` binds each ticket to the authenticated peer and an application context, expires it after the
  lifetime (default 5 minutes) and removes it when presented (single use, even if the handshake then fails).
- `ResumeAsync` offers exactly one PSK in `psk_dhe_ke` mode with the hybrid key share; if the responder answers with a
  certificate (ticket unknown, expired or replayed) the client aborts with `ResumptionRejected` instead of falling back.
- The trust provider is consulted again on every resumption.
- Trade-off (owner-accepted): a resumed session is authenticated by the PSK rather than fresh ML-DSA-87 signatures. The
  key exchange is always a fresh hybrid one, so confidentiality does not depend on the PSK.
- Tests: tests/IT.Network.Security.Tests/ResumptionTests.cs (resume, replay, client reuse, responder expiry, client
  expiry, tampered key, wrong responder, no store, trust re-evaluation, psk_ke-only offer, store bounds).