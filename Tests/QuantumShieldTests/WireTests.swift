import Foundation
import XCTest
@testable import QuantumShield

final class WireTests: XCTestCase {
    private func sample(_ n: Int = 32) -> Envelope {
        Envelope(senderID: Data(repeating: 1, count: 48), recipientID: Data(repeating: 2, count: 48), encapsulation: Data(repeating: 3, count: 1120), ciphertext: Data(repeating: 4, count: n), signature: Data(repeating: 5, count: 3309))
    }
    func testRoundTripAndLayout() throws {
        let envelope = sample()
        let bytes = try envelope.encode()
        XCTAssertEqual(bytes.count, 106 + 1120 + 32 + 3309)
        XCTAssertEqual(Array(bytes.prefix(6)), [81, 83, 72, 68, 1, 1])
        XCTAssertEqual(Array(bytes[102..<106]), [0, 0, 0, 32])
        XCTAssertEqual(try Envelope.decode(bytes), envelope)
    }
    func testEmptyAndMaximumPlaintextShape() throws {
        for n in [16, QuantumShieldLimits.maximumPlaintext + 16] {
            let e = sample(n)
            XCTAssertEqual(try Envelope.decode(e.encode()), e)
        }
    }
    func testNonZeroDataIndex() throws {
        let e = sample()
        let prefixed = Data([9, 9]) + (try e.encode())
        XCTAssertEqual(try Envelope.decode(prefixed.dropFirst(2)), e)
    }
    func testAllTruncationsAndTrailingByte() throws {
        let bytes = try sample().encode()
        for n in 0..<bytes.count { XCTAssertThrowsError(try Envelope.decode(bytes.prefix(n))) }
        XCTAssertThrowsError(try Envelope.decode(bytes + Data([0])))
    }
    func testMagicVersionSuite() throws {
        for (index, error) in [(0, QuantumShieldError.malformedEnvelope), (4, .unsupportedVersion), (5, .unsupportedSuite)] {
            var bytes = try sample().encode(); bytes[index] = 0xff
            XCTAssertThrowsError(try Envelope.decode(bytes)) { XCTAssertEqual($0 as? QuantumShieldError, error) }
        }
    }
    func testForgedLengths() throws {
        for bad in [[UInt8](repeating: 0xff, count: 4), [0,0,0,15], [0,0,0,33], [0,0,0,31]] {
            var bytes = try sample().encode(); bytes.replaceSubrange(102..<106, with: bad)
            XCTAssertThrowsError(try Envelope.decode(bytes))
        }
    }
    func testOversizedAndInvalidEncodes() throws {
        XCTAssertThrowsError(try Envelope.decode(Data(repeating: 0, count: QuantumShieldLimits.maximumEnvelope + 1)))
        XCTAssertThrowsError(try sample(15).encode())
        XCTAssertThrowsError(try sample(QuantumShieldLimits.maximumPlaintext + 17).encode())
        let e = sample()
        XCTAssertThrowsError(try Envelope(senderID: Data(), recipientID: e.recipientID, encapsulation: e.encapsulation, ciphertext: e.ciphertext, signature: e.signature).encode())
        XCTAssertThrowsError(try Envelope(senderID: e.senderID, recipientID: e.recipientID, encapsulation: Data(), ciphertext: e.ciphertext, signature: e.signature).encode())
        XCTAssertThrowsError(try Envelope(senderID: e.senderID, recipientID: e.recipientID, encapsulation: e.encapsulation, ciphertext: e.ciphertext, signature: Data()).encode())
    }
    func testContextBoundsAndDomainSeparation() throws {
        XCTAssertThrowsError(try checkedContext(Data()))
        XCTAssertThrowsError(try checkedContext(Data(repeating: 0, count: 4097)))
        XCTAssertEqual(try checkedContext(Data(repeating: 0, count: 4096)).count, 4100)
        XCTAssertNotEqual(try transcript("domain1", context: Data([1]), body: Data([2,3])), try transcript("domain2", context: Data([1]), body: Data([2,3])))
        XCTAssertNotEqual(try transcript("domain1", context: Data([1]), body: Data([2,3])), try transcript("domain1", context: Data([1,2]), body: Data([3])))
    }
    func testDeterministicMalformedInputCorpus() throws {
        // Reproducible mutations, not a substitute for coverage-guided fuzzing.
        let original = try sample().encode()
        var state: UInt64 = 0x12345678
        for _ in 0..<1000 {
            state = state &* 6364136223846793005 &+ 1
            var bytes = original
            let i = Int(state % UInt64(bytes.count))
            bytes[i] ^= 0xff
            if let parsed = try? Envelope.decode(bytes) { XCTAssertEqual(try parsed.encode(), bytes) }
        }
    }
}
