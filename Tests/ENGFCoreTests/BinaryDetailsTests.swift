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

    private func files(in folder: String, limit: Int) -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
        return names.sorted().lazy.map { (folder as NSString).appendingPathComponent($0) }.filter { path in
            (try? FileManager.default.attributesOfItem(atPath: path)[.type] as? FileAttributeType) == .typeRegular
        }.prefix(limit).map { $0 }
    }

    private func expectSameAsWhole(_ path: String, _ mismatches: inout [String]) {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)), data.count <= BinaryDetails.maximumSize,
              let streamed = try? BinaryDetails.inspect(path: path) else { return }
        if streamed != BinaryDetails.details(of: data) { mismatches.append(path) }
    }

    @Test func readInPartsGivesTheSameFactsAsReadWhole() {
        var paths = files(in: "/usr/bin", limit: 400) + files(in: "/bin", limit: 100) + files(in: "/usr/lib", limit: 100)
        paths += ["Calculator", "TextEdit", "Chess"].compactMap { Bundle(path: "/System/Applications/\($0).app")?.executablePath }
        var mismatches: [String] = []
        for path in paths { expectSameAsWhole(path, &mismatches) }
        #expect(paths.count > 100)
        #expect(mismatches.isEmpty, "\(mismatches.count) of \(paths.count) differ: \(mismatches.prefix(5))")
    }

    @Test func corruptedCopiesGiveTheSameFactsReadInPartsAsWhole() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-bin-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let sources = ["/bin/ls", Bundle(path: "/System/Applications/Calculator.app")?.executablePath].compactMap { $0 }
        var generator = SystemRandomNumberGenerator(), mismatches: [String] = []
        for (n, source) in sources.enumerated() {
            let data = try Data(contentsOf: URL(fileURLWithPath: source))
            for round in 0..<60 {
                var copy = round.isMultiple(of: 3) ? Data(data.prefix(Int.random(in: 0..<min(data.count, 70_000), using: &generator))) : data
                if !round.isMultiple(of: 3), !copy.isEmpty {
                    for _ in 0..<8 { copy[Int.random(in: 0..<min(copy.count, 8192), using: &generator)] = UInt8.random(in: 0...255, using: &generator) }
                }
                let file = folder.appendingPathComponent("\(n)-\(round)")
                try copy.write(to: file)
                expectSameAsWhole(file.path, &mismatches)
            }
        }
        #expect(mismatches.isEmpty, "\(mismatches.count) differ")
    }

    @Test(.timeLimit(.minutes(1))) func aPipeOrALinkIsNotAFile() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-binpipe-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let pipe = folder.appendingPathComponent("pipe").path, link = folder.appendingPathComponent("link").path
        try #require(mkfifo(pipe, 0o600) == 0)
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/bin/ls")
        #expect(throws: BinaryDetails.Failure.notAFile) { try BinaryDetails.inspect(path: pipe) }
        #expect(throws: BinaryDetails.Failure.notAFile) { try BinaryDetails.inspect(path: link) }
    }
}
