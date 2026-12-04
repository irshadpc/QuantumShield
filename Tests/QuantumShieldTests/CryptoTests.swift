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
    func testWrongKeysContextAndTampering() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let wrongS = try SigningPrivateKey(); let wrongR = try EncryptionPrivateKey()
        let wire = try QuantumShield.seal(Data([42]), to: r.publicKey, signedBy: s, context: context)
        XCTAssertThrowsError(try QuantumShield.open(wire, using: r, expecting: wrongS.publicKey, context: context))
        XCTAssertThrowsError(try QuantumShield.open(wire, using: wrongR, expecting: s.publicKey, context: context))
        XCTAssertThrowsError(try QuantumShield.open(wire, using: r, expecting: s.publicKey, context: context + Data([0])))
        for i in [0,4,5,6,54,102,106,1226,wire.count-1] {
            var bad = wire; bad[i] ^= 1
            XCTAssertThrowsError(try QuantumShield.open(bad, using: r, expecting: s.publicKey, context: context)) { XCTAssertEqual($0 as? QuantumShieldError, .authenticationFailed) }
        }
    }
    func testCrossPurposeRejectionAndLimits() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let wire = try QuantumShield.seal(Data([42]), to: r.publicKey, signedBy: s, context: context)
        let e = try Envelope.decode(wire)
        XCTAssertFalse(try s.publicKey.verify(e.signature, message: e.unsignedBytes(), context: context))
        XCTAssertThrowsError(try QuantumShield.seal(Data(repeating: 0, count: 1_048_577), to: r.publicKey, signedBy: s, context: context))
        XCTAssertThrowsError(try QuantumShield.seal(Data(), to: r.publicKey, signedBy: s, context: Data()))
    }
    func testReplayIsExplicitlyStateless() throws {
        let s = try SigningPrivateKey(); let r = try EncryptionPrivateKey()
        let wire = try QuantumShield.seal(Data([42]), to: r.publicKey, signedBy: s, context: context)
        for _ in 0..<2 { XCTAssertEqual(try QuantumShield.open(wire, using: r, expecting: s.publicKey, context: context), Data([42])) }
    }
}
#endif
