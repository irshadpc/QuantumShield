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

public enum QuantumShield {
    private static let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    private static let info = Data("QuantumShield/v1/suite-1/HPKE-base".utf8)

    /// The recipient public key must be authenticated independently (e.g. pinned).
    /// A fresh, single-use HPKE sender is constructed for every message.
    public static func seal(_ plaintext: Data, to recipient: EncryptionPublicKey,
                            signedBy signer: SigningPrivateKey, context: Data) throws -> Data {
        guard plaintext.count <= QuantumShieldLimits.maximumPlaintext else { throw QuantumShieldError.invalidLength }
        let ctx = try checkedContext(context)
        let senderID = signer.publicKey.fingerprint
        let recipientID = recipient.fingerprint
        let header = try Envelope.header(senderID: senderID, recipientID: recipientID, ciphertextLength: plaintext.count + 16)
        do {
            var sender = try HPKE.Sender(recipientKey: recipient.key, ciphersuite: suite, info: info)
            let enc = sender.encapsulatedKey
            guard enc.count == QuantumShieldLimits.encapsulationLength else { throw QuantumShieldError.encryptionFailed }
            let aad = header + enc + ctx
            let ciphertext = try sender.seal(plaintext, authenticating: aad)
            guard ciphertext.count == plaintext.count + 16 else { throw QuantumShieldError.encryptionFailed }
            let unsigned = header + enc + ciphertext
            let signature = try signer.key.signature(for: transcript("QuantumShield/v1/envelope-signature", context: context, body: unsigned))
            return try Envelope(senderID: senderID, recipientID: recipientID, encapsulation: enc, ciphertext: ciphertext, signature: signature).encode()
        } catch { throw QuantumShieldError.encryptionFailed }
    }

    /// Verifies against an independently trusted sender before decapsulation.
    /// This is stateless: replay prevention and authorization belong to the caller.
    public static func open(_ wire: Data, using recipient: EncryptionPrivateKey,
                            expecting signer: SigningPublicKey, context: Data) throws -> Data {
        let ctx = try checkedContext(context)
        do {
            let envelope = try Envelope.decode(wire)
            guard envelope.senderID == signer.fingerprint, envelope.recipientID == recipient.publicKey.fingerprint else { throw QuantumShieldError.authenticationFailed }
            let unsigned = try envelope.unsignedBytes()
            let input = try transcript("QuantumShield/v1/envelope-signature", context: context, body: unsigned)
            guard signer.key.isValidSignature(envelope.signature, for: input) else { throw QuantumShieldError.authenticationFailed }
            let header = try Envelope.header(senderID: envelope.senderID, recipientID: envelope.recipientID, ciphertextLength: envelope.ciphertext.count)
            var receiver = try HPKE.Recipient(privateKey: recipient.key, ciphersuite: suite, info: info, encapsulatedKey: envelope.encapsulation)
            return try receiver.open(envelope.ciphertext, authenticating: header + envelope.encapsulation + ctx)
        } catch { throw QuantumShieldError.authenticationFailed }
    }
}
#endif
