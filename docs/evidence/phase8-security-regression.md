# Phase 8 security regression report

This report maps the security requirements in `docs/03-security.md` (and the related transport and release requirements) to the automated tests that exercise them. It also records the dependency and native asset scans. Tests are xUnit v3 in `tests/`, listed as `Class.Method`. They run on every push in CI (managed build and test on Linux x64/arm64, Windows and macOS; native tests per RID). Results per run are in `docs/STATUS.md`.

A row marked **gap** has no automated test, or only partial coverage. It is listed so the owner can decide; it is not implied to be covered.

## 1. Threats, controls and tests

### Cryptographic primitives and providers

| Threat | Control | Tests |
|---|---|---|
| Wrong or non-interoperable primitive output | NIST ACVP and RFC vectors; cross-provider checks | `MLDsa87Tests.Key_generation_matches_NIST_ACVP`, `.Verification_matches_NIST_ACVP`, `.Signatures_verify_across_providers_and_bind_the_context`; `MLKem1024Tests.Key_generation_matches_NIST_ACVP`, `.Decapsulation_matches_NIST_ACVP`, `.Encapsulation_key_check_matches_NIST_ACVP`, `.Encapsulation_interoperates_across_providers`; `X25519AndArgon2idTests.X25519_matches_RFC_7748`, `.X25519_interoperates_across_providers`, `.Argon2id_matches_RFC_9106` |
| Malformed keys or ciphertexts accepted | Strict length and validity checks | `MLDsa87Tests.Malformed_inputs_are_rejected`, `MLKem1024Tests.Malformed_lengths_are_rejected`, `X25519AndArgon2idTests.X25519_rejects_small_order_and_malformed_keys`, `.Argon2id_is_deterministic_and_validates_inputs` |
| Provider fallback silently changes algorithms | Per-algorithm fallback with the same algorithm; explicit selection is exclusive | `CryptoProviderSetTests.Default_prefers_the_platform_and_falls_back_per_algorithm`, `.Explicit_selection_uses_only_the_listed_providers` |

### Identity, key files and recovery

| Threat | Control | Tests |
|---|---|---|
| Peer ID spoofing through non-canonical encodings | Strict canonical base32 and registry parsing; domain-separated fingerprint | `PeerIdTests.Matches_independent_vectors`, `.Fingerprint_is_domain_separated`, `.Only_the_canonical_form_parses`, `.Parsing_uses_the_supplied_registry`; `Base32Tests.Round_trips_every_length` |
| Cross-protocol signature reuse | Distinct signing domains; no general-purpose signing API; TLS signing limited to CertificateVerify inputs | `DelegationTests.Identity_keys_are_deterministic_from_their_seed_and_expose_no_signing_api`, `.Tls_signing_accepts_only_certificate_verify_inputs_and_uses_the_empty_context`, `.Signatures_are_bound_to_the_signer_and_signing_domain` |
| Forged, expired or revoked device delegations | ML-DSA-87 signatures, validity periods, per-device revocation by the primary | `DelegationTests.Delegation_round_trips_and_verifies_across_providers`, `.Validity_period_is_enforced`, `.Devices_are_individually_revocable_by_their_primary_only`, `.Tampered_and_malformed_delegations_are_rejected`, `.Unregistered_suites_are_rejected` |
| Key file theft, tampering or truncation | Argon2id plus AEAD, header checks before KDF, fresh salt and nonce, atomic writes | `EncryptedKeyFileTests` (all 9), including `.Every_single_bit_flip_is_rejected`, `.Header_fields_are_checked_before_key_derivation`, `.Opens_files_from_an_independent_implementation`, `.Atomic_write_replaces_the_file_and_leaves_no_temporaries`; `RelayTests.Wrong_passphrase_or_tampered_file_is_rejected`, `.Short_passphrases_are_refused`, `.Created_key_reloads_with_the_same_public_key_and_is_never_overwritten` |
| Recovery phrase errors or leakage | BIP-39 reference vectors, checksum, no echo of words in errors | `RecoveryPhraseTests` (all 10), including `.MatchesTrezorReferenceVectors`, `.DecodeRejectsMalformedPhrasesWithoutEchoingWords`, `.WrongLastWordFailsChecksum`, `.IdentityRoundTripsThroughThePhraseOnEveryProviderSet` |
| Secrets surviving disposal or leaking through the harness | Disposed keys reject use; harness never prints seeds | `NodeTests.Disposed_key_pair_rejects_use`, `RecoveryPhraseTests.ExportAfterDisposeThrows`, `IdentitySessionTests.GeneratingAfterDisposeKeepsNoKey`, `RawNodeSessionTests.LocalAndPrivateSessionsExchangeMessagesWithoutLeakingTheSeed` |

### Trust and authorisation

| Threat | Control | Tests |
|---|---|---|
| Authentication treated as authorisation | Open provider marks authenticated peers untrusted; any provider can veto | `PeerTrustTests.Open_provider_treats_authenticated_peers_as_untrusted`, `.Combined_providers_let_any_rejection_veto_trust`; `TlsSecureSessionTests.Trust_provider_can_reject_an_authenticated_peer`; `PeerSwarmTests.Trust_provider_rejection_prevents_admission` |
| Identity substitution after first contact | TOFU binding, pinning, delegation validity | `PeerTrustTests.Tofu_binds_the_first_accepted_identity_and_rejects_changes_until_removed`, `.Tofu_does_not_bind_vetoed_peers_or_lost_races`, `.Pinning_trusts_only_pinned_devices_and_can_be_changed`, `.Delegation_must_be_for_the_authenticated_device`, `.Delegation_trust_follows_validity_and_revocation` |
| Trust bypass through resumption | Trust evaluated again on every resumed handshake | `ResumptionTests.Trust_is_evaluated_again_on_resumption` |

### Secure sessions (hybrid PQC TLS 1.3)

| Threat | Control | Tests |
|---|---|---|
| Classical-only or downgraded key exchange | Only the `SecP384r1MLKEM1024` hybrid group; TLS 1.2 refused; no fallback | `TlsSecureSessionTests.Mutual_authentication_negotiates_the_hybrid_suite_and_carries_data`, `.Responder_rejects_clients_without_the_hybrid_group`, `.Initiator_rejects_a_responder_without_the_hybrid_group`, `.Unpinned_initiator_still_requires_the_hybrid_suite`, `.Responder_rejects_tls12`; `OpenSslInteropTests.Provider_responder_rejects_downgraded_openssl_clients`, `.Provider_initiator_rejects_openssl_server_without_the_hybrid_group`; `ResumptionTests.Psk_ke_only_offer_is_never_selected` |
| Impersonation or wrong peer | Mutual ML-DSA-87 certificates; expected peer ID checked before the initiator discloses its own certificate | `TlsSecureSessionTests.Initiator_rejects_a_responder_with_the_wrong_identity`, `.Responder_requires_a_client_certificate`, `.Unpinned_initiator_authenticates_any_identity_and_applies_trust`; `OpenSslInteropTests.Provider_initiator_rejects_an_openssl_server_with_an_unexpected_identity` |
| Legacy or plaintext peers reaching secure APIs | Secure layers cannot reference raw transport; plaintext and non-TLS peers are refused | `DependencyDirectionTests.Secure_layers_cannot_reach_raw_transport_transitively`, `.Libraries_reference_only_permitted_projects`; `TlsSecureSessionTests.Raw_plaintext_cannot_enter_a_secure_session`, `.Initiator_rejects_a_non_tls_responder`; `SecureSessionTests.Only_secure_sessions_can_be_multiplexed`, `.A_legacy_plaintext_protomux_peer_is_refused_by_the_secure_listener`; `PeerSwarmTests.Legacy_raw_peers_are_never_admitted`; `SwarmTests.Js_hyperswarm_server_is_found_by_raw_lookup_but_never_admitted`, `.Js_hyperswarm_client_finds_a_native_swarm_and_is_rejected`; `RawNodeSessionTests.SecureListenerOnlyAdmitsAuthenticatedPostQuantumSessions` |
| Replay and tampering | TLS 1.3 record protection; replayed flights and records fail | `TlsSecureSessionTests.Replayed_initiator_flight_is_rejected`, `.Tampered_record_fails_the_session`, `.Transport_close_without_secure_close_is_reported_as_truncation`; `MaliciousRelayTests.Relay_sees_only_ciphertext_and_tampering_never_delivers_altered_bytes` |
| Handshake resource exhaustion | Size limits, timeout, concurrent handshake limit, rate limits, temporary blocking | `TlsSecureSessionTests.Truncated_handshake_fails`, `.Oversized_handshake_is_refused`, `.Stalled_handshake_times_out`, `.Concurrent_handshake_limit_is_enforced`, `.Minimum_control_limit_accepts_full_size_records`; `RekeyAndAdmissionTests.Global_inbound_rate_limit_refuses_before_handshaking`, `.Per_endpoint_rate_limit_uses_a_one_minute_window`, `.Consecutive_failures_block_an_endpoint_temporarily`, `.Rejection_by_the_trust_provider_counts_as_a_failure_but_caller_cancellation_does_not`, `.Endpoint_tracking_is_bounded_and_fails_closed_until_entries_expire` |
| Key wear-out on long sessions | Byte and interval triggered TLS key updates | `RekeyAndAdmissionTests.Byte_threshold_triggers_key_updates_that_the_peer_applies`, `.Interval_triggers_a_key_update_only_when_data_was_sent_under_the_current_keys`, `.Manual_key_update_keeps_both_directions_working`, `.Rekey_and_limit_options_are_validated`; `OpenSslInteropTests.Provider_initiator_interoperates_with_openssl_server_including_key_update` |
| Implementation divergence from TLS 1.3 | Interop with OpenSSL in both directions | `OpenSslInteropTests` (all 5) |

### Resumption and migration

| Threat | Control | Tests |
|---|---|---|
| Ticket replay, theft or forgery | Single-use tickets, binder check, responder-bound store, expiry on both sides, fresh hybrid exchange per resumption, no early data | `ResumptionTests` (all 10), including `.Resumption_runs_a_fresh_hybrid_psk_handshake_without_certificates`, `.Replayed_ticket_is_rejected`, `.Tampered_ticket_key_fails_the_binder_check`, `.Ticket_is_rejected_by_another_responder_or_without_a_store`, `.Store_bounds_outstanding_tickets_and_revokes_by_context` |
| Session hijack through resumption state | Resumption bound to peer, session and ticket | `ResumableSessionTests.Resumption_is_rejected_for_another_peer_unknown_session_or_foreign_ticket`, `.Unknown_session_after_responder_restart_fails_fast_as_transport_lost`, `.Stale_ticket_falls_back_to_a_full_handshake` |
| Replay or duplication of application data on reconnect | Sequence numbers; duplicates dropped, gaps fail; RPCs run at most once | `ResumableSessionTests.Duplicates_are_dropped_and_gaps_fail_the_session`, `.Rpc_in_flight_during_transport_loss_runs_exactly_once`, `.Expired_recovery_window_reports_unknown_outcome_without_replay`, `.Unacked_bytes_are_bounded_and_writes_wait_while_suspended` |

### Relays and connectivity

| Threat | Control | Tests |
|---|---|---|
| Relay reads or alters traffic | Blind relay forwards only ciphertext of the end-to-end session | `MaliciousRelayTests.Relay_sees_only_ciphertext_and_tampering_never_delivers_altered_bytes`; `AdaptiveConnectivityTests.Relay_fallback_carries_only_ciphertext_of_the_pqc_session` |
| Path change relaxes security | Fresh handshake on upgrade or migration; only transport errors move to the next path | `AdaptiveConnectivityTests.Direct_upgrade_migrates_a_live_transfer_byte_exact_with_a_fresh_handshake`, `.Failed_direct_upgrades_back_off_and_the_relayed_session_keeps_working`, `.Losing_the_relay_recovers_through_the_next_relay_without_losing_bytes`, `.No_path_fails_with_the_last_path_error_and_options_are_validated` |
| Unwanted exposure as a volunteer relay | Opt-in only, withdrawn on dispose | `AdaptiveConnectivityTests.Volunteer_relays_are_used_only_when_opted_in_and_withdraw_on_dispose` |
| Relay abuse | Native relay limits, validated options | `RelayTests.Defaults_match_the_native_relay_limits`, `IT.HyperDHT.Tests.RelayTests.Invalid_relay_options_are_rejected_before_any_native_call`; container test `native/docker-relay-test.sh` |

### Discovery and swarm admission

| Threat | Control | Tests |
|---|---|---|
| Forged, rolled-back or equivocating contact records | Signed, expiring, sequence-checked records; bounded store | `ContactRecordTests` (all 5); `ContactRecordStoreTests` (all 8), including `.Sequence_rules_reject_rollback_and_equivocation`, `.Store_is_bounded_and_remembers_sequences_of_evicted_records`; `SecureSessionTests.Contact_records_are_exchanged_and_verified_over_rpc` |
| Private topic discovery by outsiders | Topic derived from the shared secret; domain-separated topic kinds | `DiscoveryTopicsTests.Private_topic_matches_vectors`, `.Secret_mismatch_yields_an_unrelated_topic`, `.Topic_kinds_are_domain_separated`; `PeerSwarmTests.Private_topic_requires_the_same_secret` |
| Admission flooding and unwanted peers | Peer limits, ban and allow lists, self-connection block, bounded resolver, backoff | `PeerSwarmTests.Peer_limit_and_policy_hooks_are_enforced`, `.Ban_and_allow_lists_control_admission`, `.Another_device_with_the_same_identity_is_blocked_as_self`, `.Unreachable_addresses_back_off_exponentially`; `PeerResolverTests.Dht_resolver_is_bounded` |
| Connecting to a different identity than requested | Contact-record dial pins the identity | `PeerSwarmTests.Connect_to_peer_uses_contact_records_and_pins_the_identity`; `SwarmTests.Peer_topic_resolution_connects_to_a_specific_identity` |

### Wire parsing and resource bounds

| Threat | Control | Tests |
|---|---|---|
| Malformed DHT data | Truncation and count checks without unbounded allocation | `ManagedTests.Truncated_peer_record_is_rejected`, `.Truncated_relay_address_is_rejected`, `.Excessive_counts_are_rejected_without_allocating` |
| Bootstrap poisoning or leaving the isolated network | Public network rejects private bootstrap nodes; isolation test proves loopback-only traffic | `ManagedTests.Public_network_rejects_private_bootstrap_nodes`, `.Non_ipv4_or_portless_bootstrap_nodes_are_rejected`; CI step `native/isolation-test.sh` (strace) |
| Malformed multiplexer input and memory exhaustion | Canonical compact encoding, frame limits, channel limits, credit flow control | `ProtomuxInteropTests.Compact_encoding_rejects_non_canonical_out_of_range_and_truncated_integers`, `.Compact_encoding_rejects_invalid_utf8_and_oversized_strings`; `MultiplexerTests.Message_size_is_bounded_by_the_frame_limit`, `.Oversized_frames_and_truncated_sessions_fail_the_multiplexer`, `.Remote_channel_limit_rejects_further_opens`, `.An_overflowing_plain_channel_is_closed_and_the_session_keeps_flowing`, `.An_unsupported_session_format_version_fails_the_multiplexer`; `MuxStreamTests.A_peer_exceeding_its_credit_aborts_the_stream`, `.Malformed_stream_handshakes_are_rejected_and_windows_are_bounded`, `.Close_without_end_is_reported_as_truncation_not_end_of_stream`; `RpcAndNegotiationTests.Protocol_violations_close_the_rpc_channel`, `.Handlers_beyond_the_limit_get_busy_and_cancellation_reaches_the_handler`, `.Incompatible_and_malformed_peers_are_rejected_and_the_listener_continues` |
| Native ABI mismatch or use-after-free across the interop boundary | Generated layouts checked against the native probe; disposal and loop-thread contracts | `AbiLayoutTests.Generated_struct_layouts_match_native_abi_probe`; `HyperDhtInstanceTests` (all 5); `UvLoopThreadTests` (all 6); `NativeLoadSmokeTests.EnsureLoaded_reports_failure_instead_of_simulating_success`; `NativeLifecycleSmokeTests.Shipped_libuv_is_the_pinned_version`. The fork's relay tests (`test_relay_node`, `test_blind_relay`) ran clean under ASan, LSan and UBSan in Phase 7 (STATUS). The whole fork unit suite runs under ASan, LSan and UBSan in CI (job `native-sanitizers`, 8.8); this found and fixed two reference cycles that leaked abandoned queries and punches (STATUS 8.8) |

### Gaps and residual risks (owner review)

| Item | Status |
|---|---|
| Coverage-guided fuzzing of parsers (DHT records, compact encoding, TLS records, contact records, key files) | Required before 1.0 (owner, STATUS 8.7). Implemented in 8.8: `native/fuzz-native.sh` (the fork's 9 libFuzzer targets under ASan and UBSan) and `tests/fuzz/fuzz-managed.sh` (9 SharpFuzz targets: multiplexer, negotiation, stream handshake, identity records, peer IDs and recovery phrases, key files, DHT values, TLS server and client handshakes). CI jobs `fuzz-native` and `fuzz-managed` run each target for 60 s on every push. Found and fixed: a multiplexer shutdown race (ArgumentOutOfRangeException). See STATUS 8.8 |
| Independent security review of the BouncyCastle TLS 1.3 integration and the hyperdht-cpp fork | **gap**: in-repo review only (`docs/evidence/phase4-bc-tls-review.md`, `phase1-upstream-audit.md`) |
| Responder identity visible to any active initiator; relays and DHT see addresses, timing and volume | Accepted, documented behaviour (`docs/03-security.md`, STATUS Phase 4 and 7); no concealment features by requirement |
| Revocation does not propagate to offline peers immediately | Accepted limitation by requirement |
| Managed memory cannot be reliably erased | Best effort by requirement; not promised |
| Mobile (Android, iOS) runtime security tests | **gap**: no mobile runtime tests; scope is an owner decision (STATUS 8.7) |
| Windows Control Flow Guard | Required before 1.0 (owner, STATUS 8.7). Implemented in 8.8: `/guard:cf` for the fork, libudx and the vcpkg libsodium; `native/scan-native.py` fails a PE image without CFG. See section 3 and STATUS 8.8 |
| Authenticode and NuGet author signing | Not required for 1.0 (owner, STATUS 8.7); needs an owner-provided certificate. NuGet.org adds its repository signature |

## 2. Dependency scans

Reproduce with:

```
dotnet package list --project IT.Network.slnx --vulnerable --include-transitive --format json
dotnet package list --project IT.Network.slnx --deprecated --include-transitive --format json
(cd tests/interop/<oracle> && npm audit)
```

| Scan | Scope | Result (2026-12-16, Windows, .NET SDK from global.json) |
|---|---|---|
| NuGet vulnerable, direct and transitive | 29 projects, advisory data from nuget.org (GitHub advisory database) | 0 vulnerable packages |
| NuGet deprecated, direct and transitive | 29 projects | 0 deprecated packages |
| npm audit (test-only interop oracles, never shipped) | hyperdht 6.29.1, hyperdht 6.37.0, hyperswarm 4.17.2, protomux 3.13.1 | 0 vulnerabilities each |

The CI package job runs the vulnerable-package scan on every push and in every release build, and fails on any finding. The output is published as `dependency-scan.txt` in the feed artifact and listed in `SHA256SUMS`. The check was proved to fail with a deliberately vulnerable probe project (System.Text.Json 8.0.0, GHSA-hh2w-p6rv-4g7w and GHSA-8g4q-xg66-9fp4: exit 1). NuGet audit also runs during every restore, and repository-wide `TreatWarningsAsErrors` turns audit warnings into build errors.

## 3. Native asset scan

`native/scan-native.py DIR...` (Python standard library only) checks every shipped `libhyperdht`, `hyperdht`, `libuv` and `uv` binary. The CI package job runs it over all collected RIDs and publishes `native-scan.txt`. Policy failures exit 1:

- **ELF:** no writable+executable segment, non-executable stack, RELRO and BIND_NOW (full RELRO), no TEXTREL, RPATH/RUNPATH only `$ORIGIN`.
- **PE:** ASLR, DEP and high-entropy ASLR; no writable+executable section; Control Flow Guard (`GUARD_CF`, a non-empty CF function table and the instrumented flag in the load configuration; added in 8.8).
- **Mach-O:** no writable+executable segment, no executable stack, rpaths relative to the image.

Linkage policy (no shared libsodium, no exported libuv or libsodium symbols, `$ORIGIN` / `@rpath` loading) stays in `native/inspect-linux.sh` and `native/build-windows.ps1`.

Results on the CI artifacts of run 49728816029 (win-x64 and win-arm64 from run 49728201181, same native sources):

| RID | Result before this increment | After |
|---|---|---|
| linux-x64, linux-arm64 (glibc) | **FAIL**: no BIND_NOW (partial RELRO) for both libraries | `native/build-linux.sh` now links with `-z relro -z now`. A local linux-x64 rebuild passes every check, keeps the linkage policy and runs the benchmark. CI proof is pending (STATUS 8.5) |
| linux-musl-x64, linux-musl-arm64 | Pass (Alpine links with `-z now` by default) | Pass |
| win-x64, win-arm64 | Pass. Informational: no Control Flow Guard, no Authenticode signature | Unchanged. CFG needs `/guard:cf` for the fork and the vcpkg libsodium triplet; signing needs an owner-provided certificate |
| osx-arm64 | Pass. Informational: linker (ad hoc) code signature present | Unchanged |
| osx-x64 | Not scanned (artifact not yet available) | Covered by the CI package job |

Informational items never fail the scan: stack protector and FORTIFY imports (present on glibc builds) and signature presence. CFG was informational until 8.8 and is now a policy failure.
