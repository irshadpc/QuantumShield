import Foundation

public enum QuantumShieldError: Error, Equatable, Sendable {
    case malformedEnvelope, unsupportedVersion, unsupportedSuite, invalidLength
    case invalidContext, authenticationFailed, encryptionFailed, invalidKey
    case storageFailure(Int32)
}

public enum QuantumShieldLimits {
    public static let maximumPlaintext = 1_048_576
    public static let maximumContext = 4096
    public static let keyIDLength = 48
    public static let encapsulationLength = 1120
    public static let signatureLength = 3309
    public static let signingPublicKeyLength = 1952
    public static let encryptionPublicKeyLength = 1216
    public static let headerLength = 106
    public static let maximumEnvelope = headerLength + encapsulationLength + maximumPlaintext + 16 + signatureLength
}

// Wire format is deliberately private to this SDK, not a standard HPKE container.
struct Envelope: Sendable, Equatable {
    static let magic = Data([0x51, 0x53, 0x48, 0x44]) // QSHD
    let senderID: Data
    let recipientID: Data
    let encapsulation: Data
    let ciphertext: Data
    let signature: Data

    static func header(senderID: Data, recipientID: Data, ciphertextLength: Int) throws -> Data {
        guard senderID.count == 48, recipientID.count == 48,
              (16...QuantumShieldLimits.maximumPlaintext + 16).contains(ciphertextLength) else {
            throw QuantumShieldError.invalidLength
        }
        var result = magic
        result.append(contentsOf: [1, 1]) // version, suite
        result.append(senderID)
        result.append(recipientID)
        result.append(be32(ciphertextLength))
        return result
    }

    func unsignedBytes() throws -> Data {
        guard encapsulation.count == QuantumShieldLimits.encapsulationLength else { throw QuantumShieldError.invalidLength }
        return try Self.header(senderID: senderID, recipientID: recipientID, ciphertextLength: ciphertext.count) + encapsulation + ciphertext
    }

    func encode() throws -> Data {
        guard signature.count == QuantumShieldLimits.signatureLength else { throw QuantumShieldError.invalidLength }
        return try unsignedBytes() + signature
    }

    static func decode(_ input: Data) throws -> Self {
        let minimum = QuantumShieldLimits.headerLength + QuantumShieldLimits.encapsulationLength + 16 + QuantumShieldLimits.signatureLength
        guard (minimum...QuantumShieldLimits.maximumEnvelope).contains(input.count) else { throw QuantumShieldError.invalidLength }
        // Use a zero-based copy; Data slices may retain nonzero startIndex.
        let bytes = [UInt8](input)
        guard Data(bytes[0..<4]) == magic else { throw QuantumShieldError.malformedEnvelope }
        guard bytes[4] == 1 else { throw QuantumShieldError.unsupportedVersion }
        guard bytes[5] == 1 else { throw QuantumShieldError.unsupportedSuite }
        let length = bytes[102..<106].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard length >= 16, length <= UInt32(QuantumShieldLimits.maximumPlaintext + 16) else { throw QuantumShieldError.invalidLength }
        let encEnd = QuantumShieldLimits.headerLength + QuantumShieldLimits.encapsulationLength
        let cipherEnd = encEnd + Int(length)
        guard bytes.count == cipherEnd + QuantumShieldLimits.signatureLength else { throw QuantumShieldError.malformedEnvelope }
        return Self(senderID: Data(bytes[6..<54]), recipientID: Data(bytes[54..<102]),
                    encapsulation: Data(bytes[106..<encEnd]), ciphertext: Data(bytes[encEnd..<cipherEnd]), signature: Data(bytes[cipherEnd...]))
    }
}

func be32(_ n: Int) -> Data {
    let v = UInt32(n) // internal callers bound all inputs first
    return Data([UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16), UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)])
}

func checkedContext(_ context: Data) throws -> Data {
    guard !context.isEmpty, context.count <= QuantumShieldLimits.maximumContext else { throw QuantumShieldError.invalidContext }
    return be32(context.count) + context
}

// Fixed labels end in a zero separator; variable context is length-prefixed.
func transcript(_ label: String, context: Data, body: Data) throws -> Data {
    try Data(label.utf8) + Data([0]) + checkedContext(context) + body
}
