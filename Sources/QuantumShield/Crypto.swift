#if canImport(CryptoKit) && (os(iOS) || os(macOS))
import Foundation
import CryptoKit

// Separate types enforce key purpose. No private bytes are exposed publicly.
public struct SigningPublicKey: Sendable {
    let key: MLDSA65.PublicKey
    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == QuantumShieldLimits.signingPublicKeyLength else { throw QuantumShieldError.invalidKey }
        do { key = try .init(rawRepresentation: rawRepresentation) } catch { throw QuantumShieldError.invalidKey }
    }
    init(_ key: MLDSA65.PublicKey) { self.key = key }
    public var rawRepresentation: Data { key.rawRepresentation }
    public var fingerprint: Data { Data(SHA384.hash(data: Data("QuantumShield/v1/signing-key\0".utf8) + rawRepresentation)) }
    public func verify(_ signature: Data, message: Data, context: Data) throws -> Bool {
        guard message.count <= QuantumShieldLimits.maximumPlaintext else { throw QuantumShieldError.invalidLength }
        let input = try transcript("QuantumShield/v1/message-signature", context: context, body: message)
        guard signature.count == QuantumShieldLimits.signatureLength else { return false }
        return key.isValidSignature(signature, for: input)
    }
}

public struct SigningPrivateKey: Sendable {
    let key: MLDSA65.PrivateKey
    public init() throws { key = try .init() }
    init(_ key: MLDSA65.PrivateKey) { self.key = key }
    public var publicKey: SigningPublicKey { SigningPublicKey(key.publicKey) }
    public func sign(_ message: Data, context: Data) throws -> Data {
        guard message.count <= QuantumShieldLimits.maximumPlaintext else { throw QuantumShieldError.invalidLength }
        return try key.signature(for: transcript("QuantumShield/v1/message-signature", context: context, body: message))
    }
}

public struct EncryptionPublicKey: Sendable {
    let key: XWingMLKEM768X25519.PublicKey
    public init(rawRepresentation: Data) throws {
        guard rawRepresentation.count == QuantumShieldLimits.encryptionPublicKeyLength else { throw QuantumShieldError.invalidKey }
        do { key = try .init(rawRepresentation: rawRepresentation) } catch { throw QuantumShieldError.invalidKey }
    }
    init(_ key: XWingMLKEM768X25519.PublicKey) { self.key = key }
    public var rawRepresentation: Data { key.rawRepresentation }
    public var fingerprint: Data { Data(SHA384.hash(data: Data("QuantumShield/v1/encryption-key\0".utf8) + rawRepresentation)) }
}

public struct EncryptionPrivateKey: Sendable {
    let key: XWingMLKEM768X25519.PrivateKey
    public init() throws { key = try .generate() }
    init(_ key: XWingMLKEM768X25519.PrivateKey) { self.key = key }
    public var publicKey: EncryptionPublicKey { EncryptionPublicKey(key.publicKey) }
}

protocol QuantumShieldCryptoBackend: Sendable {
    func sha384(_ data: Data) -> Data
    func hpkeSeal(_ plaintext: Data, to recipient: EncryptionPublicKey, info: Data, aadBuilder: (Data) -> Data) throws -> (encapsulation: Data, ciphertext: Data)
    func hpkeOpen(_ ciphertext: Data, using recipient: EncryptionPrivateKey, encapsulation: Data, info: Data, aad: Data) throws -> Data
}

struct AppleCryptoKitBackend: QuantumShieldCryptoBackend {
    private static let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256

    func sha384(_ data: Data) -> Data {
        Data(SHA384.hash(data: data))
    }

    func hpkeSeal(_ plaintext: Data, to recipient: EncryptionPublicKey, info: Data, aadBuilder: (Data) -> Data) throws -> (encapsulation: Data, ciphertext: Data) {
        var sender = try HPKE.Sender(recipientKey: recipient.key, ciphersuite: Self.suite, info: info)
        let enc = sender.encapsulatedKey
        let ciphertext = try sender.seal(plaintext, authenticating: aadBuilder(enc))
        return (enc, ciphertext)
    }

    func hpkeOpen(_ ciphertext: Data, using recipient: EncryptionPrivateKey, encapsulation: Data, info: Data, aad: Data) throws -> Data {
        var receiver = try HPKE.Recipient(privateKey: recipient.key, ciphersuite: Self.suite, info: info, encapsulatedKey: encapsulation)
        return try receiver.open(ciphertext, authenticating: aad)
    }
}

public enum QuantumShield {
    private static let backend: any QuantumShieldCryptoBackend = AppleCryptoKitBackend()

    /// Inspects unauthenticated wire header metadata (version, suite, flags, key fingerprints).
    /// Do not trust returned fields for authorization before `open(_:using:expecting:context:)` succeeds.
    public static func inspectHeader(_ wire: Data) throws -> EnvelopeHeader {
        try Envelope.decodeHeader(wire)
    }

    private static func hpkeInfo(suite: CipherSuite, senderID: Data, recipientID: Data, ctx: Data) -> Data {
        var input = Data("QuantumShield/v2/hpke-info\0".utf8)
        input.append(suite.rawValue)
        input.append(senderID)
        input.append(recipientID)
        input.append(ctx)
        return backend.sha384(input)
    }

    /// The recipient public key must be authenticated independently (e.g. pinned).
    /// A fresh, single-use HPKE sender is constructed for every message.
    public static func seal(_ plaintext: Data, to recipient: EncryptionPublicKey,
                            signedBy signer: SigningPrivateKey, context: Data,
                            padding: PaddingPolicy = .none) throws -> Data {
        let suite: CipherSuite = .xwingMLKEM768MLDSA65
        let (payload, flags) = try applyPadding(plaintext, policy: padding)
        let ctx = try checkedContext(context)
        let senderID = signer.publicKey.fingerprint
        let recipientID = recipient.fingerprint
        let header = try Envelope.header(suite: suite, flags: flags, senderID: senderID, recipientID: recipientID, ciphertextLength: payload.count + 16)
        let info = hpkeInfo(suite: suite, senderID: senderID, recipientID: recipientID, ctx: ctx)
        do {
            let (enc, ciphertext) = try backend.hpkeSeal(payload, to: recipient, info: info) { enc in
                header + enc + ctx
            }
            guard enc.count == suite.encapsulationLength, ciphertext.count == payload.count + 16 else {
                throw QuantumShieldError.encryptionFailed
            }
            let unsigned = header + enc + ciphertext
            let signature = try signer.key.signature(for: transcript("QuantumShield/v2/envelope-signature", context: context, body: unsigned))
            return try Envelope(suite: suite, flags: flags, senderID: senderID, recipientID: recipientID, encapsulation: enc, ciphertext: ciphertext, signature: signature).encode()
        } catch { throw QuantumShieldError.encryptionFailed }
    }

    /// Verifies against an independently trusted sender before decapsulation.
    /// This is stateless: replay prevention and authorization belong to the caller.
    public static func open(_ wire: Data, using recipient: EncryptionPrivateKey,
                            expecting signer: SigningPublicKey, context: Data) throws -> Data {
        let ctx = try checkedContext(context)
        // Propagate structural/version/suite errors so callers can handle migration cleanly.
        let envelope = try Envelope.decode(wire)
        do {
            guard envelope.senderID == signer.fingerprint, envelope.recipientID == recipient.publicKey.fingerprint else { throw QuantumShieldError.authenticationFailed }
            let unsigned = try envelope.unsignedBytes()
            let input = try transcript("QuantumShield/v2/envelope-signature", context: context, body: unsigned)
            guard signer.key.isValidSignature(envelope.signature, for: input) else { throw QuantumShieldError.authenticationFailed }
            let header = try Envelope.header(suite: envelope.suite, flags: envelope.flags, senderID: envelope.senderID, recipientID: envelope.recipientID, ciphertextLength: envelope.ciphertext.count)
            let info = hpkeInfo(suite: envelope.suite, senderID: envelope.senderID, recipientID: envelope.recipientID, ctx: ctx)
            let plaintext = try backend.hpkeOpen(envelope.ciphertext, using: recipient, encapsulation: envelope.encapsulation, info: info, aad: header + envelope.encapsulation + ctx)
            return envelope.flags.contains(.padded) ? try removePadding(plaintext) : plaintext
        } catch { throw QuantumShieldError.authenticationFailed }
    }
}
#endif
