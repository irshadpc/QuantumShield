import Foundation

public enum QuantumShieldError: Error, Equatable, Sendable {
    case malformedEnvelope, unsupportedVersion, unsupportedSuite, invalidLength
    case invalidContext, authenticationFailed, encryptionFailed, invalidKey
    case storageFailure(Int32)
}

public enum CipherSuite: UInt8, Sendable, Equatable {
    /// X-Wing (ML-KEM-768 + X25519) HPKE (SHA-256 / AES-256-GCM) + ML-DSA-65.
    case xwingMLKEM768MLDSA65 = 1

    public var encapsulationLength: Int {
        switch self {
        case .xwingMLKEM768MLDSA65: return 1120
        }
    }

    public var signatureLength: Int {
        switch self {
        case .xwingMLKEM768MLDSA65: return 3309
        }
    }

    public var signingPublicKeyLength: Int {
        switch self {
        case .xwingMLKEM768MLDSA65: return 1952
        }
    }

    public var encryptionPublicKeyLength: Int {
        switch self {
        case .xwingMLKEM768MLDSA65: return 1216
        }
    }
}

public struct EnvelopeFlags: OptionSet, Sendable, Equatable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    /// Plaintext is ISO/IEC 7816-4 padded inside the AEAD ciphertext.
    public static let padded = EnvelopeFlags(rawValue: 1 << 0)
    static let supportedMask: UInt8 = EnvelopeFlags.padded.rawValue
}

public enum PaddingPolicy: Sendable, Equatable {
    case none
    /// Pads plaintext with ISO/IEC 7816-4 (0x80 followed by 0x00...) to a multiple of `size` bytes (16...4096).
    case blockSize(Int)
}

public struct EnvelopeHeader: Sendable, Equatable {
    public let version: UInt8
    public let suite: CipherSuite
    public let flags: EnvelopeFlags
    public let senderID: Data
    public let recipientID: Data
    public let ciphertextLength: Int
}

public enum QuantumShieldLimits {
    public static let wireVersion: UInt8 = 2
    public static let maximumPlaintext = 1_048_576
    public static let maximumContext = 4096
    public static let minimumPaddingBlock = 16
    public static let maximumPaddingBlock = 4096
    public static let keyIDLength = 48
    public static let encapsulationLength = CipherSuite.xwingMLKEM768MLDSA65.encapsulationLength
    public static let signatureLength = CipherSuite.xwingMLKEM768MLDSA65.signatureLength
    public static let signingPublicKeyLength = CipherSuite.xwingMLKEM768MLDSA65.signingPublicKeyLength
    public static let encryptionPublicKeyLength = CipherSuite.xwingMLKEM768MLDSA65.encryptionPublicKeyLength
    public static let headerLength = 107 // magic(4) + version(1) + suite(1) + flags(1) + senderID(48) + recipientID(48) + len(4)
    public static let maximumEnvelope = headerLength + encapsulationLength + maximumPlaintext + 16 + signatureLength
}

func applyPadding(_ plaintext: Data, policy: PaddingPolicy) throws -> (Data, EnvelopeFlags) {
    switch policy {
    case .none:
        guard plaintext.count <= QuantumShieldLimits.maximumPlaintext else { throw QuantumShieldError.invalidLength }
        return (plaintext, [])
    case .blockSize(let blockSize):
        guard (QuantumShieldLimits.minimumPaddingBlock...QuantumShieldLimits.maximumPaddingBlock).contains(blockSize) else {
            throw QuantumShieldError.invalidLength
        }
        let remainder = (plaintext.count + 1) % blockSize
        let zeroCount = remainder == 0 ? 0 : (blockSize - remainder)
        let paddedLength = plaintext.count + 1 + zeroCount
        guard paddedLength <= QuantumShieldLimits.maximumPlaintext else { throw QuantumShieldError.invalidLength }
        var out = Data(capacity: paddedLength)
        out.append(plaintext)
        out.append(0x80)
        if zeroCount > 0 { out.append(contentsOf: repeatElement(UInt8(0), count: zeroCount)) }
        return (out, .padded)
    }
}

func removePadding(_ padded: Data) throws -> Data {
    guard padded.count >= QuantumShieldLimits.minimumPaddingBlock else { throw QuantumShieldError.authenticationFailed }
    let bytes = [UInt8](padded)
    var idx = bytes.count - 1
    while idx >= 0 && bytes[idx] == 0x00 { idx -= 1 }
    guard idx >= 0 && bytes[idx] == 0x80 else { throw QuantumShieldError.authenticationFailed }
    return Data(bytes[0..<idx])
}

// Wire format is deliberately private to this SDK, not a standard HPKE container.
struct Envelope: Sendable, Equatable {
    static let magic = Data([0x51, 0x53, 0x48, 0x44]) // QSHD
    let suite: CipherSuite
    let flags: EnvelopeFlags
    let senderID: Data
    let recipientID: Data
    let encapsulation: Data
    let ciphertext: Data
    let signature: Data

    init(suite: CipherSuite = .xwingMLKEM768MLDSA65, flags: EnvelopeFlags = [],
         senderID: Data, recipientID: Data, encapsulation: Data, ciphertext: Data, signature: Data) {
        self.suite = suite
        self.flags = flags
        self.senderID = senderID
        self.recipientID = recipientID
        self.encapsulation = encapsulation
        self.ciphertext = ciphertext
        self.signature = signature
    }

    static func header(suite: CipherSuite = .xwingMLKEM768MLDSA65, flags: EnvelopeFlags = [],
                       senderID: Data, recipientID: Data, ciphertextLength: Int) throws -> Data {
        guard flags.rawValue & ~EnvelopeFlags.supportedMask == 0 else { throw QuantumShieldError.malformedEnvelope }
        guard senderID.count == QuantumShieldLimits.keyIDLength,
              recipientID.count == QuantumShieldLimits.keyIDLength,
              (16...QuantumShieldLimits.maximumPlaintext + 16).contains(ciphertextLength) else {
            throw QuantumShieldError.invalidLength
        }
        var result = magic
        result.append(contentsOf: [QuantumShieldLimits.wireVersion, suite.rawValue, flags.rawValue])
        result.append(senderID)
        result.append(recipientID)
        result.append(be32(ciphertextLength))
        return result
    }

    func unsignedBytes() throws -> Data {
        guard encapsulation.count == suite.encapsulationLength else { throw QuantumShieldError.invalidLength }
        return try Self.header(suite: suite, flags: flags, senderID: senderID, recipientID: recipientID, ciphertextLength: ciphertext.count) + encapsulation + ciphertext
    }

    func encode() throws -> Data {
        guard signature.count == suite.signatureLength else { throw QuantumShieldError.invalidLength }
        return try unsignedBytes() + signature
    }

    static func decodeHeader(_ input: Data) throws -> EnvelopeHeader {
        guard input.count >= QuantumShieldLimits.headerLength else { throw QuantumShieldError.invalidLength }
        // Use a zero-based copy; Data slices may retain nonzero startIndex.
        let bytes = [UInt8](input.prefix(QuantumShieldLimits.headerLength))
        guard Data(bytes[0..<4]) == magic else { throw QuantumShieldError.malformedEnvelope }
        guard bytes[4] == QuantumShieldLimits.wireVersion else { throw QuantumShieldError.unsupportedVersion }
        guard let suite = CipherSuite(rawValue: bytes[5]) else { throw QuantumShieldError.unsupportedSuite }
        let rawFlags = bytes[6]
        guard rawFlags & ~EnvelopeFlags.supportedMask == 0 else { throw QuantumShieldError.malformedEnvelope }
        let length = bytes[103..<107].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard length >= 16, length <= UInt32(QuantumShieldLimits.maximumPlaintext + 16) else { throw QuantumShieldError.invalidLength }
        return EnvelopeHeader(
            version: bytes[4],
            suite: suite,
            flags: EnvelopeFlags(rawValue: rawFlags),
            senderID: Data(bytes[7..<55]),
            recipientID: Data(bytes[55..<103]),
            ciphertextLength: Int(length)
        )
    }

    static func decode(_ input: Data) throws -> Self {
        let hdr = try decodeHeader(input)
        let minimum = QuantumShieldLimits.headerLength + hdr.suite.encapsulationLength + 16 + hdr.suite.signatureLength
        let maximum = QuantumShieldLimits.headerLength + hdr.suite.encapsulationLength + QuantumShieldLimits.maximumPlaintext + 16 + hdr.suite.signatureLength
        guard (minimum...maximum).contains(input.count) else { throw QuantumShieldError.invalidLength }
        let encEnd = QuantumShieldLimits.headerLength + hdr.suite.encapsulationLength
        let cipherEnd = encEnd + hdr.ciphertextLength
        guard input.count == cipherEnd + hdr.suite.signatureLength else { throw QuantumShieldError.malformedEnvelope }
        let bytes = [UInt8](input)
        return Self(
            suite: hdr.suite,
            flags: hdr.flags,
            senderID: hdr.senderID,
            recipientID: hdr.recipientID,
            encapsulation: Data(bytes[QuantumShieldLimits.headerLength..<encEnd]),
            ciphertext: Data(bytes[encEnd..<cipherEnd]),
            signature: Data(bytes[cipherEnd...])
        )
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
