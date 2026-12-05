# Security review and threat model

## Assets, adversaries and boundaries

Protect payload confidentiality, sender authenticity, envelope integrity, private seeds, and identity binding. Adversaries can record traffic now, manipulate traffic, send arbitrary frames, replay valid messages, attempt key substitution, and later obtain quantum resources. Trust assumptions: sound provider and algorithms, healthy OS entropy, correct independently authenticated public keys, secure endpoint, and app-level authorization. Malicious OS/process, compromised recipients, screenshots, side channels, and insider misuse are not solved here. No formal security proof of the envelope composition.

| Threat | Implemented mitigation | Residual risk / next action |
|---|---|---|
| Harvest-now/decrypt-later | X-Wing hybrid key establishment, AES-256-GCM | Computational assumptions; future cryptanalysis; static recipient key compromise breaks recorded ciphertext (no forward secrecy) |
| Quantum signature forgery | ML-DSA-65 | New cryptanalysis; composite/hybrid signatures are not implemented |
| Downgrade / confusion | `CipherSuite` registry, signed version/suite/flags, fail-closed reserved flags, `unsupportedVersion`/`unsupportedSuite` surfaced cleanly | Future protocol negotiation must authenticate offers and enforce minimum suite policy |
| Key substitution | Trusted recipient/sender keys explicitly passed, role-specific SHA-384 fingerprints, identities bound in HPKE `info` and AAD | Independent authenticated directory and revocation necessary |
| Ciphertext/tag/metadata tampering | HPKE AEAD + signed transcript + `SHA-384` HPKE `info` binding (`suite`, identities, context) | Cannot claim timing uniformity; release builds, iOS 26, and CI verification remain pending |
| Cross-protocol misuse | Distinct v2/v1 domain labels, length-prefixed context, role-specific key types | Caller must use canonical application context and authenticate intended purpose |
| Nonce reuse | Fresh single-message HPKE context | OS RNG failures and provider defects; no custom RNG injection |
| Replay / duplicated payment | Explicitly stateless | Durable transactional idempotency/unique nonce consumption, expiry, and authorization required |
| Malicious length / trailing bytes | 1 MiB cap, per-suite field lengths, 107-byte header pre-check and exact length check before full buffer allocation | Pre-allocation transport limits, CPU/memory budgets, and rate limits still required |
| Signature/decapsulation/padding oracle | Verify known sender before decapsulation; structural wire errors fail before crypto; all crypto and unpadding failures collapse into `authenticationFailed` (unpadding runs only after signature + AEAD verify) | Signature verification CPU DoS and timing differences remain |
| Key theft / backups | Device-only unlocked software Keychain storage, no public secret export | In-memory copies, device compromise, no hardware non-exportability or recovery |
| Key rollback / stale trust | Explicit expected public key and no overwrite | Authenticated versioned key directory, revocation, and key retirement policy |
| Side channels | Delegates primitive operations to CryptoKit | Provider + wrapper assessment required; `Data` is not a secure memory allocator |
| Supply chain | No third-party package dependencies | OS updates, compiler and CI integrity; signed releases, SBOM, and vulnerability monitoring required |
| Privacy | Ciphertext for payload; optional ISO/IEC 7816-4 block padding (`PaddingPolicy.blockSize`) hides exact payload length when enabled | Observable `senderID`/`recipientID` fingerprints and publicly verifiable signatures; unpadded envelopes still leak exact length |
| Endpoint compromise | Not handled | Hardware-backed Secure Enclave provider, endpoint hardening, and attestation if required |
| Offline double spending | Not handled | Separate ledger/secure hardware/reconciliation protocol required |
| AI agent unauthorized tool calls | Signatures can bind a canonical tool request | Scoped capabilities, policy, audience, user consent, and audit still required |

## Operational controls

- Never log plaintext, keys, context secrets, shared secrets, or entire envelopes; use sanitized correlation IDs and coarse error metrics.
- Never trust `QuantumShield.inspectHeader(_:)` output for authorization; treat it strictly as unauthenticated routing/key-lookup metadata until `open(_:using:expecting:context:)` succeeds.
- Treat public key onboarding as a trust ceremony. Keep a trusted key registry with lifecycle, tenant, audience, validity, and revocation. Plan lost-device recovery before storing device-only keys.
- Validate business intent independently of signature. Sign canonical integer amounts and currency, account identifiers, recipient, unique transaction ID, expiry, and environment. Reject ambiguous serialization and user-supplied identity claims. For a payment, consume request ID and mutate the ledger in the same transaction. Signature alone is not nonrepudiation in a legal sense.
- Use TLS with appropriate platform and server configuration. This SDK is not a TLS implementation. Do not use it to roll a messaging ratchet or transport protocol.
- On vulnerability discovery: stop new writes with the affected suite, rotate credentials, and re-encrypt stored data where feasible; do not silently downgrade. Retain old decrypt capability only under explicit controlled migration policy. Historic signatures require a trust/timestamp archival policy.
- No claim of FIPS 140 validation, ISO certification, RBI compliance, or PCI DSS compliance. Review applicable controls separately.

## Reporting a vulnerability

Do not open public GitHub issues for suspected cryptographic or security vulnerabilities. Report them privately via GitHub Security Advisories for this repository, including affected version/commit, reproduction steps, and impact assessment.
