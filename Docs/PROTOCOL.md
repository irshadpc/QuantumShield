# Wire protocol, version 1 (experimental)

All sizes are bytes. Byte concatenation is `||`. U32 is unsigned big-endian. No padding or optional fields. Suite 1 is the Apple CryptoKit XWingMLKEM768X25519_SHA256_AES_GCM_256 HPKE base mode + pure ML-DSA-65 signature. This is an SDK-specific container, NOT a registered IETF protocol or standard composite signature. Apple documents an X-Wing draft reference; the current CFRG work remains an Internet-Draft as of 2026-12-04. Interoperability and provider changes must be tested; freeze exact suite semantics before production.

| Offset | Length | Field |
|---|---:|---|
| 0 | 4 | ASCII QSHD |
| 4 | 1 | version 0x01 |
| 5 | 1 | suite 0x01 |
| 6 | 48 | sender signing key ID |
| 54 | 48 | recipient encryption key ID |
| 102 | 4 | ciphertext length C, inclusive of 16-byte AEAD tag |
| 106 | 1120 | X-Wing encapsulated key E |
| 1226 | C | HPKE ciphertext |
| 1226+C | 3309 | ML-DSA-65 signature |

C is 16..1048592 inclusive. Maximum wire length 1053127 bytes (106+1120+1048592+3309). Fixed per-message overhead: 4551 bytes. Raw public key sizes: X-Wing 1216, ML-DSA-65 1952. Context length 1..4096 bytes. Empty plaintext supported.

Let `H` be the 106-byte header and `CTX = U32(len(context)) || context`. Key IDs are SHA-384 of ASCII `QuantumShield/v1/signing-key` or `QuantumShield/v1/encryption-key` followed by a zero octet and the corresponding raw public key. These are identifiers, not certificates. Context is not serialized in the envelope; supply it out of band.

- HPKE `info` is UTF-8 `QuantumShield/v1/suite-1/HPKE-base` (no terminator).
- HPKE AAD is `H || E || CTX`.
- Encrypt exactly once per newly constructed HPKE context; CryptoKit handles nonce/key derivation and RNG.
- Signature covers UTF-8 `QuantumShield/v1/envelope-signature` || 0x00 || CTX || H || E || ciphertext, using pure ML-DSA-65 with default empty FIPS context.
- Standalone signatures cover UTF-8 `QuantumShield/v1/message-signature` || 0x00 || CTX || message, distinct from envelope signatures.
- Receiver bounds input, rejects unknown version/suite and noncanonical lengths, compares fingerprints to explicitly trusted keys, verifies signature, then opens HPKE with identical info/AAD. No plaintext is returned on any failure. The public open operation collapses attacker-controlled wire/crypto failures into authenticationFailed; local context validation remains separate. Errors are not guaranteed timing-indistinguishable.

No sender identity hiding: sender and recipient IDs are public, signatures are publicly verifiable, lengths leak. Replay accepted at cryptographic level by design. Use a durable transactional uniqueness constraint on (tenant, operation, request ID), atomic with effects. Use fresh verifier-generated challenge and expiry for proof-of-possession. Merely choosing a unique context does not enforce freshness. No timestamp generated or trusted by SDK.

## References (reviewed 2026-12-04)

- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- Apple CryptoKit PQ workflows: https://developer.apple.com/documentation/CryptoKit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows
- Apple sample HPKE: https://developer.apple.com/videos/play/wwdc2025/314/
- X-Wing draft: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- PQ HPKE draft: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
- HPKE RFC 9180: https://www.rfc-editor.org/rfc/rfc9180
- PQ engineering RFC 9958: https://www.rfc-editor.org/rfc/rfc9958
- TLS hybrid RFC 10024 (distinct from this SDK): https://www.rfc-editor.org/rfc/rfc10024
