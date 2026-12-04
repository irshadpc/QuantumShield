# Release gates / verification record

Status: 0.1.0-alpha, 2026-12-04. Source candidate, not approved for real secrets or money.

Executed in Linux Swift 6.2.1: manifest validation and 9 wire codec XCTest cases, including 1,000 deterministic mutations and every truncation of one sample. The test log records the actual run. Linux does not compile the Apple-only branches; it cannot validate Apple crypto or Keychain. The tests are not cryptographic known-answer tests. CI was created but not run. Apple SDK signatures were checked against published documentation, not a local SDK.

Required before any production release:

1. Build with Xcode 26+ on macOS 26 and iOS 26 simulator and physical device, debug and release; verify CryptoTests actually execute. Test all supported CPU/OS versions. Treat warnings, sanitizer findings and failed tests as release blockers.
2. Run published NIST ACVP FIPS 203/204 vectors, X-Wing vectors for the actual provider revision and applicable PQ HPKE vectors using the underlying provider. Check cross-implementation encryption, public-key encoding, ML-DSA validation, signature domain framing, ciphertext/tag layout and draft-version compatibility; record exact vectors, OS build and hashes. No vectors have been executed or bundled as of this release.
3. Freeze a reviewed suite and envelope specification. Independently review the encrypt-then-sign composition, context, recipient and sender binding, KEM validation/implicit rejection, key ID semantics, downgrade and replay policy. Do not infer formal proof from use of standards.
4. Run coverage-guided fuzzing of codec and API under ASan/UBSan where applicable, concurrency stress, malformed public key tests, resource-exhaustion tests, adversarial signature inputs, and fault injection; verify no crash, memory blowup, plaintext release or policy bypass. Linux deterministic mutations do not replace fuzzing.
5. Test Keychain lifecycle on signed, entitled apps: duplicate add, locked/unlocked device, missing/wrong key, restore, revoke, rotation, reinstall, access groups, concurrency, access-denied and deletion. Assess hardware-backed provider separately; do not market current software seeds as Secure Enclave.
6. Benchmark latency, memory and battery on representative older supported devices for sizes 0/1KiB/64KiB/1MiB. Set rate limits and operational SLOs using actual measurements, not invented performance numbers.
7. Implement application-specific authenticated onboarding, key revocation, transactional replay protection, authorization, disaster recovery and data retention. Test cross-tenant requests, canonical encoding and idempotent retry after crash. Never deploy as a payment authorization system by itself.
8. Independent cryptography and application security audit, fix findings, repeat tests; verify NIST errata, IETF draft status and OS advisories. Establish vulnerability reporting, SBOM/provenance, signed tags, reproducible source release and ownership/licensing before distribution.

Future optional work: Linux/server provider using Swift Crypto (pin reviewed compatible version); algorithm migration policy; separately reviewed hybrid signatures; Apple hardware-backed provider; streaming protocol only after security design; formal verification and interoperability harness. No automatic fallback.
