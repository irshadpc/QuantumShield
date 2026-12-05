# Wire protocol, version 2 (experimental)

All sizes are bytes. Byte concatenation is `||`. U32 is unsigned big-endian. Suite 1 is the Apple CryptoKit `XWingMLKEM768X25519_SHA256_AES_GCM_256` HPKE base mode + pure ML-DSA-65 signature. This is an SDK-specific container, NOT a registered IETF protocol or standard composite signature. Apple documents an X-Wing draft reference; the current CFRG work remains an Internet-Draft as of 2026-12-04. Interoperability and provider changes must be tested; freeze exact suite semantics before production.

| Offset | Length | Field |
|---|---:|---|
| 0 | 4 | ASCII `QSHD` |
| 4 | 1 | version `0x02` |
| 5 | 1 | suite `0x01` |
| 6 | 1 | flags (`0x00` unpadded, `0x01` ISO/IEC 7816-4 padded; bits 1..7 reserved, must be 0) |
| 7 | 48 | sender signing key ID |
| 55 | 48 | recipient encryption key ID |
| 103 | 4 | ciphertext length `C`, inclusive of 16-byte AEAD tag |
| 107 | 1120 | X-Wing encapsulated key `E` |
| 1227 | `C` | HPKE ciphertext |
| 1227+`C` | 3309 | ML-DSA-65 signature |

`C` is `16..1048592` inclusive. Maximum wire length is `1053128` bytes (`107+1120+1048592+3309`). Fixed per-message overhead (unpadded): `4552` bytes. Raw public key sizes: X-Wing `1216`, ML-DSA-65 `1952`. Context length `1..4096` bytes. Empty plaintext supported.

Let `H` be the 107-byte header and `CTX = U32(len(context)) || context`. Key IDs are SHA-384 of ASCII `QuantumShield/v1/signing-key` or `QuantumShield/v1/encryption-key` followed by a zero octet and the corresponding raw public key (retained from v1 for Keychain compatibility). These are identifiers, not certificates. Context is not serialized in the envelope; supply it out of band.

- Optional padding (`flags & 0x01 == 0x01`): plaintext is padded inside the AEAD payload using ISO/IEC 7816-4 (`0x80` followed by `0x00` octets) to a caller-selected block size (`16..4096` bytes). Padded payload length must not exceed `1048576` bytes. Reserved flag bits (`flags & 0xfe`) must be zero; decoders fail closed with `malformedEnvelope`.
- HPKE `info` is the 48-byte `SHA-384(UTF-8("QuantumShield/v2/hpke-info") || 0x00 || suite || senderID || recipientID || CTX)`, binding the derived HPKE symmetric key to the suite, identities, and context.
- HPKE AAD is `H || E || CTX`.
- Encrypt exactly once per newly constructed HPKE context; CryptoKit handles nonce/key derivation and RNG.
- Envelope signature covers `UTF-8("QuantumShield/v2/envelope-signature") || 0x00 || CTX || H || E || ciphertext`, using pure ML-DSA-65 with default empty FIPS context.
- Standalone signatures cover `UTF-8("QuantumShield/v1/message-signature") || 0x00 || CTX || message`, distinct from envelope signatures.
- Header inspection (`inspectHeader`) parses unauthenticated header metadata (`version`, `suite`, `flags`, `senderID`, `recipientID`, `ciphertextLength`) for routing/key lookup only; never trust inspected fields for authorization before `open` succeeds.
- Receiver validates local context, decodes and validates structural wire fields (`magic`, `version`, `suite`, reserved `flags`, and canonical lengths before allocating full payload buffers), propagating `malformedEnvelope`, `unsupportedVersion`, `unsupportedSuite`, and `invalidLength` so callers can handle migration cleanly. It then compares fingerprints to explicitly trusted keys, verifies the ML-DSA-65 signature, opens HPKE with identical `info`/AAD, and removes ISO/IEC 7816-4 padding if `flags.padded` is set. No plaintext is returned on any failure; all cryptographic verification, decapsulation, and unpadding failures collapse into `authenticationFailed`. Errors are not guaranteed timing-indistinguishable.

No sender identity hiding: sender and recipient IDs are public and signatures are publicly verifiable. Unpadded envelopes leak exact plaintext length; use `PaddingPolicy.blockSize(...)` when length hiding is required. Replay is accepted at the cryptographic level by design. Use a durable transactional uniqueness constraint on `(tenant, operation, request ID)`, atomic with effects. Use fresh verifier-generated challenge and expiry for proof-of-possession. Merely choosing a unique context does not enforce freshness. No timestamp is generated or trusted by the SDK.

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
