# Security review and threat model

## Assets, adversaries and boundaries

Protect payload confidentiality, sender authenticity, envelope integrity, private seeds and identity binding. Adversaries can record traffic now, manipulate traffic, send arbitrary frames, replay valid messages, attempt key substitution and later obtain quantum resources. Trust assumptions: sound provider and algorithms, healthy OS entropy, correct independently authenticated public keys, secure endpoint and app-level authorization. Malicious OS/process, compromised recipients, screenshots, side channels, and insider misuse are not solved here. No formal security proof of the envelope composition.

| Threat | Implemented mitigation | Residual risk / next action |
|---|---|---|
| Harvest-now/decrypt-later | X-Wing hybrid key establishment, AES-256-GCM | Computational assumptions; future cryptanalysis; recipient secret compromise breaks recorded ciphertext |
| Quantum signature forgery | ML-DSA-65 | New cryptanalysis; hybrid signatures are not implemented |
| Downgrade / confusion | fixed suite, signed version and suite, strict parser | future protocol negotiation must authenticate offers and minimum policy |
| Key substitution | trusted recipient/sender keys explicitly passed, role-specific fingerprints | independent authenticated directory and revocation necessary |
| Ciphertext/tag/metadata tampering | HPKE AEAD + signed transcript | cannot claim timing uniformity, native backend untested here |
| Cross-protocol misuse | distinct domain labels, length-prefixed context, role-specific key types | caller must use canonical application context and authenticate intended purpose |
| Nonce reuse | fresh single-message HPKE context | OS RNG failures and provider defects; no custom RNG injection |
| Replay / duplicated payment | explicitly stateless | durable transactional idempotency/unique nonce consumption, expiry, and authorization required |
| Malicious length / trailing bytes | 1 MiB cap, fixed field lengths, exact framing | pre-allocation transport limits, CPU/memory budgets and rate limits required |
| Signature/decapsulation oracle | verify known sender before decapsulation, uniform remote error code | signature verification CPU DoS and timing differences remain |
| Key theft / backups | device-only unlocked software Keychain storage, no public secret export | in-memory copies, device compromise, no hardware non-exportability or recovery |
| Key rollback / stale trust | explicit expected public key and no overwrite | authenticated versioned key directory, revocation and key retirement policy |
| Side channels | delegates primitive operations to CryptoKit | provider + wrapper assessment required; Data is not a secure memory allocator |
| Supply chain | no third-party package dependencies | OS updates, compiler and CI integrity; signed releases and vulnerability monitoring required |
| Privacy | ciphertext only for payload | observable IDs, lengths, signature; no anonymous sender/padding |
| Endpoint compromise | not handled | hardware-backed provider, endpoint hardening, attestation if required |
| Offline double spending | not handled | separate ledger/secure hardware/reconciliation protocol required |
| AI agent unauthorized tool calls | signatures can bind a canonical tool request | scoped capabilities, policy, audience, user consent and audit still required |

## Operational controls

- Never log plaintext, keys, context secrets, shared secrets, or entire envelopes; use sanitized correlation IDs and coarse error metrics.
- Treat public key onboarding as a trust ceremony. Keep a trusted key registry with lifecycle, tenant, audience, validity and revocation. Plan lost-device recovery before storing device-only keys.
- Validate business intent independently of signature. Sign canonical integer amounts and currency, account identifiers, recipient, unique transaction ID, expiry and environment. Reject ambiguous serialization and user-supplied identity claims. For a payment, consume request ID and mutate the ledger in the same transaction. Signature alone is not nonrepudiation in a legal sense.
- Use TLS with appropriate platform and server configuration. This SDK is not a TLS implementation. Do not use it to roll a messaging ratchet or transport protocol.
- On vulnerability discovery: stop new writes with affected suite, rotate credentials and re-encrypt stored data where feasible; do not silently downgrade. Retain old decrypt capability only under explicit controlled migration policy. Historic signatures require trust/timestamp archival policy.
- No claim of FIPS 140 validation, ISO certification, RBI compliance or PCI DSS compliance. Review applicable controls separately.
