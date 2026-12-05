#if canImport(CryptoKit) && (os(iOS) || os(macOS))
import Foundation
import XCTest
@testable import QuantumShield

final class CryptoTests: XCTestCase {
    let context = Data("payments/v1|tenant-A|request-123".utf8)

    func testSignatureAndPublicKeyImport() throws {
        let signer = try SigningPrivateKey()
        let pub = try SigningPublicKey(rawRepresentation: signer.publicKey.rawRepresentation)
        let msg = Data("payment receipt".utf8)
        let sig = try signer.sign(msg, context: context)
        XCTAssertEqual(sig.count, 3309)
        XCTAssertTrue(try pub.verify(sig, message: msg, context: context))
        XCTAssertFalse(try pub.verify(sig, message: msg + Data([0]), context: context))
        XCTAssertFalse(try pub.verify(sig, message: msg, context: context + Data([0])))
        XCTAssertFalse(try SigningPrivateKey().publicKey.verify(sig, message: msg, context: context))
        XCTAssertFalse(try pub.verify(sig.dropLast(), message: msg, context: context))
        XCTAssertThrowsError(try signer.sign(msg, context: Data()))
        XCTAssertThrowsError(try SigningPublicKey(rawRepresentation: Data()))
        XCTAssertThrowsError(try EncryptionPublicKey(rawRepresentation: Data()))
    }

    func testEnvelopeRoundTripAndFreshEncapsulation() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let pub = try EncryptionPublicKey(rawRepresentation: r.publicKey.rawRepresentation)
        for msg in [Data(), Data("confidential".utf8), Data(repeating: 42, count: 1_048_576)] {
            let a = try QuantumShield.seal(msg, to: pub, signedBy: s, context: context)
            let b = try QuantumShield.seal(msg, to: pub, signedBy: s, context: context)
            XCTAssertEqual(try QuantumShield.open(a, using: r, expecting: s.publicKey, context: context), msg)
            XCTAssertNotEqual(try Envelope.decode(a).encapsulation, try Envelope.decode(b).encapsulation)
        }
    }

    func testInspectHeader() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let msg = Data("header-check".utf8)
        let wire = try QuantumShield.seal(msg, to: r.publicKey, signedBy: s, context: context)
        let header = try QuantumShield.inspectHeader(wire)
        XCTAssertEqual(header.version, 2)
        XCTAssertEqual(header.suite, .xwingMLKEM768MLDSA65)
        XCTAssertEqual(header.flags, [])
        XCTAssertEqual(header.senderID, s.publicKey.fingerprint)
        XCTAssertEqual(header.recipientID, r.publicKey.fingerprint)
        XCTAssertEqual(header.ciphertextLength, msg.count + 16)
    }

    func testPaddingRoundTripAndLengthHiding() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let m1 = Data([0x41])
        let m255 = Data(repeating: 0x42, count: 255)
        let m256 = Data(repeating: 0x43, count: 256)

        let w1 = try QuantumShield.seal(m1, to: r.publicKey, signedBy: s, context: context, padding: .blockSize(256))
        let w255 = try QuantumShield.seal(m255, to: r.publicKey, signedBy: s, context: context, padding: .blockSize(256))
        let w256 = try QuantumShield.seal(m256, to: r.publicKey, signedBy: s, context: context, padding: .blockSize(256))

        XCTAssertEqual(w1.count, w255.count)
        XCTAssertEqual(w1.count, 107 + 1120 + 256 + 16 + 3309)
        XCTAssertEqual(w256.count, 107 + 1120 + 512 + 16 + 3309)
        XCTAssertEqual(try QuantumShield.inspectHeader(w1).flags, .padded)

        XCTAssertEqual(try QuantumShield.open(w1, using: r, expecting: s.publicKey, context: context), m1)
        XCTAssertEqual(try QuantumShield.open(w255, using: r, expecting: s.publicKey, context: context), m255)
        XCTAssertEqual(try QuantumShield.open(w256, using: r, expecting: s.publicKey, context: context), m256)
    }

    func testWrongKeysContextAndTampering() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let wrongS = try SigningPrivateKey(); let wrongR = try EncryptionPrivateKey()
        let wire = try QuantumShield.seal(Data([42]), to: r.publicKey, signedBy: s, context: context)
        XCTAssertThrowsError(try QuantumShield.open(wire, using: r, expecting: wrongS.publicKey, context: context)) {
            XCTAssertEqual($0 as? QuantumShieldError, .authenticationFailed)
        }
        XCTAssertThrowsError(try QuantumShield.open(wire, using: wrongR, expecting: s.publicKey, context: context)) {
            XCTAssertEqual($0 as? QuantumShieldError, .authenticationFailed)
        }
        XCTAssertThrowsError(try QuantumShield.open(wire, using: r, expecting: s.publicKey, context: context + Data([0]))) {
            XCTAssertEqual($0 as? QuantumShieldError, .authenticationFailed)
        }

        // Structural/version/suite errors propagate cleanly from open().
        let structuralCases: [(Int, UInt8, QuantumShieldError)] = [
            (0, 1, .malformedEnvelope),
            (4, 1, .unsupportedVersion),
            (5, 1, .unsupportedSuite),
            (6, 0x02, .malformedEnvelope),
            (103, 1, .invalidLength),
            (106, 1, .malformedEnvelope)
        ]
        for (index, mask, expected) in structuralCases {
            var bad = wire
            bad[index] ^= mask
            XCTAssertThrowsError(try QuantumShield.open(bad, using: r, expecting: s.publicKey, context: context)) {
                XCTAssertEqual($0 as? QuantumShieldError, expected)
            }
        }

        // Valid-flag toggle and authenticated body/identity mutations collapse to .authenticationFailed.
        for i in [6, 7, 55, 107, 1227, wire.count - 1] {
            var bad = wire
            bad[i] ^= 1
            XCTAssertThrowsError(try QuantumShield.open(bad, using: r, expecting: s.publicKey, context: context)) {
                XCTAssertEqual($0 as? QuantumShieldError, .authenticationFailed)
            }
        }
    }

    func testCrossPurposeRejectionAndLimits() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let wire = try QuantumShield.seal(Data([42]), to: r.publicKey, signedBy: s, context: context)
        let e = try Envelope.decode(wire)
        XCTAssertFalse(try s.publicKey.verify(e.signature, message: e.unsignedBytes(), context: context))
        XCTAssertThrowsError(try QuantumShield.seal(Data(repeating: 0, count: 1_048_577), to: r.publicKey, signedBy: s, context: context))
        XCTAssertThrowsError(try QuantumShield.seal(Data(), to: r.publicKey, signedBy: s, context: Data()))
        XCTAssertThrowsError(try QuantumShield.seal(Data([1]), to: r.publicKey, signedBy: s, context: context, padding: .blockSize(8)))
    }

    func testReplayIsExplicitlyStateless() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let wire = try QuantumShield.seal(Data([42]), to: r.publicKey, signedBy: s, context: context)
        for _ in 0..<2 {
            XCTAssertEqual(try QuantumShield.open(wire, using: r, expecting: s.publicKey, context: context), Data([42]))
        }
    }
}
#endif
