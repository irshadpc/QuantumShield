# QuantumShield 0.2.0-alpha

A Swift 6.2, Apple-native, post-quantum-resistant cryptographic SDK prototype. **Not audited; not production approved.** No guarantee of quantum-proof security. It implements signatures as evidence of possession/authenticity under a trusted key, not zero-knowledge proofs.

## Compatibility

Full API: iOS 26+ and macOS 26+, Xcode 26+ (Swift 6.2+). No external package dependencies. Linux builds and tests the wire codec only; cryptographic APIs are currently Apple-only behind an internal `QuantumShieldCryptoBackend` seam. No classical-only fallback. Older Xcode/SDK versions (including 16.4) cannot compile the PQ API. No claim of FIPS 140-3 validation, PCI compliance, or interoperability with an arbitrary HPKE application.

## Install locally

Clone or unzip and open `Package.swift` in Xcode. In an app, File → Add Package Dependencies → Add Local → select QuantumShield; add the QuantumShield product to your target. On macOS 26 with Xcode 26 or newer selected:

```sh
swift --version
xcodebuild -version
swift test
swift test -c release
```

## Example

```swift
import Foundation
import QuantumShield

let alice = try SigningPrivateKey()
let bob = try EncryptionPrivateKey()
// Demo only: a real application authenticates these keys before using them.
let trustedAlice = alice.publicKey
let trustedBob = bob.publicKey
let context = Data("example.payments/v1|tenant-42|request-123".utf8)
let message = Data("Payment instruction".utf8)

// Optional ISO/IEC 7816-4 padding hides exact payload length (default is .none).
let encrypted = try QuantumShield.seal(
    message,
    to: trustedBob,
    signedBy: alice,
    context: context,
    padding: .blockSize(256)
)

// Optional unauthenticated header inspection for key lookup / routing only.
let header = try QuantumShield.inspectHeader(encrypted)

let decrypted = try QuantumShield.open(
    encrypted,
    using: bob,
    expecting: trustedAlice,
    context: context
)

let signature = try alice.sign(message, context: context)
let verified = try trustedAlice.verify(signature, message: message, context: context)
```

Context is mandatory and must be identical on both sides. Use a canonical application-specific encoding including protocol, environment, tenant, purpose, audience, and unique transaction/challenge ID; the simple text above is illustrative only. Context is not encrypted by this library or sent on the wire. Never include secret context unless your application's transport protects it. A signature does not prove that an underlying claim is true or that the signer is authorized. Authenticate keys via a trusted provisioning mechanism. Never trust `inspectHeader(_:)` output, fingerprints, or a public key supplied by the same untrusted message as proof of identity.

## Key storage (Apple only)

```swift
let vault = try KeychainKeyStore(service: "com.example.app.quantumshield")
try vault.store(alice)
try vault.store(bob)
// Persist trusted public keys in your authenticated key directory separately.
let reloadedAlice = try vault.loadSigningKey(expected: trustedAlice)
let reloadedBob = try vault.loadEncryptionKey(expected: trustedBob)
// Rotation: provision new key, publish its authenticated public key, then retire old keys.
// try vault.deleteSigningKey(trustedAlice)
```

Keychain uses device-only, unlocked-only, non-synchronizing generic password entries. These are software seeds, not hardware non-exportable keys. macOS data-protection Keychain may require a correctly signed/entitled application. No auto-overwrite or regenerate-on-error. Public key/fingerprint lookup is mandatory. There is no public raw private-key export API, but private keys exist in app memory; reliable zeroization is not promised. Deleting a keychain entry does not clear extant in-memory copies or revoke the public key.

## What is and is not implemented

- Single-shot signed X-Wing HPKE encryption (with `SHA-384` HPKE `info` bound to suite, identities, and context), ML-DSA-65 signatures, role-specific SHA-384 fingerprints, key import, bounded canonical Wire v2 binary envelope with fail-closed `EnvelopeFlags`, optional ISO/IEC 7816-4 block padding (`PaddingPolicy`), unauthenticated header inspection (`inspectHeader`), and optional Keychain storage.
- Explicit `CipherSuite` registry (currently Suite 1 only). Version, suite, and reserved flag checks fail closed and propagate structural errors cleanly from `open(_:using:expecting:context:)` before cryptographic verification. New suites require new reviewed wire IDs; do not negotiate based on attacker-supplied values.
- No direct KEM secret export, caller-managed nonce, insecure algorithm switch, streaming API, custom cryptographic primitives, or dependency download.
- No replay cache, PKI, revocation service, key rotation service, ratchet, forward secrecy against later recipient-key theft, post-compromise recovery, Secure Enclave provider, Linux crypto provider, password hashing, zero-knowledge proofs, or cryptocurrency consensus.
- Encryption is for messages up to 1 MiB (inclusive of optional padding); enforce ingress request limits before allocating `Data`, authenticate/authorize callers, and rate-limit validation. Do not use this format as a TLS substitute.

See `Docs/PROTOCOL.md`, `Docs/SECURITY.md`, and `Docs/RELEASE-GATES.md`. All 18 unit tests (`7` `CryptoTests` and `11` `WireTests`) pass locally on macOS (debug); release builds, iOS 26, Keychain integration tests, CI verification, interoperability vectors, and independent security audit remain required before shipping.

