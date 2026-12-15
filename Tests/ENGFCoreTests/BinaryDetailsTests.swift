import Foundation
import Testing
import CryptoKit
@testable import ENGFCore

@Suite("Binary details") struct BinaryDetailsTests {
    @Test func readsARealSystemBinary() throws {
        let details = try BinaryDetails.inspect(path: "/bin/ls")
        let direct = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: "/bin/ls"))).map { String(format: "%02x", $0) }.joined()
        #expect(details.sha256 == direct)
        #expect(!details.architectures.isEmpty)
        #expect(details.architectures.allSatisfy { ["arm64", "arm64e", "x86_64"].contains($0) })
        #expect(details.libraries.contains { $0.hasSuffix("libSystem.B.dylib") })
        #expect(!details.entropyOfWholeFile)
        #expect(details.entropy > 3 && details.entropy < BinaryDetails.packedThreshold)
        #expect(!details.looksPackedOrEncrypted)
    }

    @Test func aBundleStandsForItsExecutable() throws {
        let bundle = try BinaryDetails.inspect(path: "/System/Applications/Calculator.app")
        #expect(!bundle.architectures.isEmpty && bundle.sha256.count == 64)
    }

    @Test func entropyIsLowForRepeatsAndHighForRandomBytes() {
        #expect(BinaryDetails.entropy(of: Data(repeating: 7, count: 8192), in: 0..<8192) == 0)
        let random = Data((0..<65_536).map { _ in UInt8.random(in: 0...255) })
        #expect(BinaryDetails.entropy(of: random, in: 0..<random.count) > BinaryDetails.packedThreshold)
        #expect(BinaryDetails.details(of: random).looksPackedOrEncrypted)
        #expect(BinaryDetails.entropy(of: random, in: 5..<5) == 0 && BinaryDetails.entropy(of: random, in: 0..<(random.count + 1)) == 0)
    }

    @Test func aTextFileHasNoMachOFactsAndDoesNotCrash() {
        let details = BinaryDetails.details(of: Data("#!/bin/sh\necho hi\n".utf8))
        #expect(details.architectures.isEmpty && details.libraries.isEmpty && details.entropyOfWholeFile)
    }

    @Test func truncatedAndCorruptedSlicesOfARealBinaryNeverTrap() throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: "/bin/ls"))
        for length in [0, 1, 3, 4, 8, 20, 28, 32, 64, 200, 1000, 5000] { _ = MachO.slices(in: data.prefix(length)) }
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            var copy = Data(data.prefix(8192))
            for _ in 0..<8 { copy[Int.random(in: 0..<copy.count, using: &generator)] = UInt8.random(in: 0...255, using: &generator) }
            _ = BinaryDetails.details(of: copy)
        }
    }

    @Test func aHugeCountInAFatHeaderIsCapped() {
        var data = Data([0xCA, 0xFE, 0xBA, 0xBE, 0xFF, 0xFF, 0xFF, 0xFF])
        data.append(Data(repeating: 0xFF, count: 200))
        #expect(MachO.slices(in: data).isEmpty)
    }

    @Test func aMissingFileAndADirectoryFail() {
        #expect(throws: BinaryDetails.Failure.unreadable) { try BinaryDetails.inspect(path: "/nonexistent/x") }
        #expect(throws: BinaryDetails.Failure.notAFile) { try BinaryDetails.inspect(path: "/dev/null") }
    }
}
