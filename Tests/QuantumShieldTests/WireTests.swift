import Foundation
import XCTest
@testable import QuantumShield

final class WireTests: XCTestCase {
    private func sample(_ n: Int = 32, flags: EnvelopeFlags = []) -> Envelope {
        Envelope(
            suite: .xwingMLKEM768MLDSA65,
            flags: flags,
            senderID: Data(repeating: 1, count: 48),
            recipientID: Data(repeating: 2, count: 48),
            encapsulation: Data(repeating: 3, count: 1120),
            ciphertext: Data(repeating: 4, count: n),
            signature: Data(repeating: 5, count: 3309)
        )
    }

    func testRoundTripAndLayout() throws {
        let envelope = sample()
        let bytes = try envelope.encode()
        XCTAssertEqual(bytes.count, 107 + 1120 + 32 + 3309)
        XCTAssertEqual(Array(bytes.prefix(7)), [81, 83, 72, 68, 2, 1, 0])
        XCTAssertEqual(Array(bytes[103..<107]), [0, 0, 0, 32])
        XCTAssertEqual(try Envelope.decode(bytes), envelope)
    }

    func testDecodeHeaderAndFlags() throws {
        let envelope = sample(flags: .padded)
        let bytes = try envelope.encode()
        let header = try Envelope.decodeHeader(bytes)
        XCTAssertEqual(header.version, 2)
        XCTAssertEqual(header.suite, .xwingMLKEM768MLDSA65)
        XCTAssertEqual(header.flags, .padded)
        XCTAssertEqual(header.senderID, envelope.senderID)
        XCTAssertEqual(header.recipientID, envelope.recipientID)
        XCTAssertEqual(header.ciphertextLength, 32)

        for badFlag: UInt8 in [0x02, 0x80, 0xff] {
            var bad = bytes
            bad[6] = badFlag
            XCTAssertThrowsError(try Envelope.decodeHeader(bad)) {
                XCTAssertEqual($0 as? QuantumShieldError, .malformedEnvelope)
            }
            XCTAssertThrowsError(try Envelope.decode(bad)) {
                XCTAssertEqual($0 as? QuantumShieldError, .malformedEnvelope)
            }
            XCTAssertThrowsError(try Envelope.header(
                flags: EnvelopeFlags(rawValue: badFlag),
                senderID: envelope.senderID,
                recipientID: envelope.recipientID,
                ciphertextLength: 32
            )) {
                XCTAssertEqual($0 as? QuantumShieldError, .malformedEnvelope)
            }
        }
    }

    func testPaddingRoundTripAndBounds() throws {
        let (raw, rawFlags) = try applyPadding(Data([1, 2, 3]), policy: .none)
        XCTAssertEqual(raw, Data([1, 2, 3]))
        XCTAssertEqual(rawFlags, [])

        let (p0, f0) = try applyPadding(Data(), policy: .blockSize(256))
        let (p1, f1) = try applyPadding(Data([0x41]), policy: .blockSize(256))
        let (p255, f255) = try applyPadding(Data(repeating: 0x42, count: 255), policy: .blockSize(256))
        let (p256, f256) = try applyPadding(Data(repeating: 0x43, count: 256), policy: .blockSize(256))

        XCTAssertEqual(f0, .padded)
        XCTAssertEqual(f1, .padded)
        XCTAssertEqual(f255, .padded)
        XCTAssertEqual(f256, .padded)
        XCTAssertEqual(p0.count, 256)
        XCTAssertEqual(p1.count, 256)
        XCTAssertEqual(p255.count, 256)
        XCTAssertEqual(p256.count, 512)

        XCTAssertEqual(try removePadding(p0), Data())
        XCTAssertEqual(try removePadding(p1), Data([0x41]))
        XCTAssertEqual(try removePadding(p255), Data(repeating: 0x42, count: 255))
        XCTAssertEqual(try removePadding(p256), Data(repeating: 0x43, count: 256))

        for badBlock in [0, 15, 4097] {
            XCTAssertThrowsError(try applyPadding(Data([1]), policy: .blockSize(badBlock))) {
                XCTAssertEqual($0 as? QuantumShieldError, .invalidLength)
            }
        }
        XCTAssertThrowsError(try applyPadding(Data(repeating: 0, count: QuantumShieldLimits.maximumPlaintext), policy: .blockSize(16))) {
            XCTAssertEqual($0 as? QuantumShieldError, .invalidLength)
        }

        for malformed in [Data(), Data([0x80]), Data(repeating: 0x00, count: 16), Data(repeating: 0x41, count: 16)] {
            XCTAssertThrowsError(try removePadding(malformed)) {
                XCTAssertEqual($0 as? QuantumShieldError, .authenticationFailed)
            }
        }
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

    func testMagicVersionSuiteAndFlags() throws {
        for (index, error) in [
            (0, QuantumShieldError.malformedEnvelope),
            (4, .unsupportedVersion),
            (5, .unsupportedSuite),
            (6, .malformedEnvelope)
        ] {
            var bytes = try sample().encode()
            bytes[index] = 0xff
            XCTAssertThrowsError(try Envelope.decode(bytes)) {
                XCTAssertEqual($0 as? QuantumShieldError, error)
            }
        }
    }

    func testForgedLengths() throws {
        for bad in [[UInt8](repeating: 0xff, count: 4), [0, 0, 0, 15], [0, 0, 0, 33], [0, 0, 0, 31]] {
            var bytes = try sample().encode()
            bytes.replaceSubrange(103..<107, with: bad)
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
        XCTAssertNotEqual(try transcript("domain1", context: Data([1]), body: Data([2, 3])), try transcript("domain2", context: Data([1]), body: Data([2, 3])))
        XCTAssertNotEqual(try transcript("domain1", context: Data([1]), body: Data([2, 3])), try transcript("domain1", context: Data([1, 2]), body: Data([3])))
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
