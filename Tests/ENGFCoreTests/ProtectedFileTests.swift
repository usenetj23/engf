import Foundation
import Testing
@testable import ENGFCore

@Suite("Protected file") struct ProtectedFileTests {
    private func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("protected-file-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func mode(of url: URL) throws -> Int {
        try #require(FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int)
    }

    @Test func writesTheWholeFileReadableByItsOwnerOnly() throws {
        let dir = try folder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("configuration.json")
        try ProtectedFile.write(Data("first".utf8), to: url)
        try ProtectedFile.write(Data("second".utf8), to: url)
        #expect(try Data(contentsOf: url) == Data("second".utf8))
        #expect(try mode(of: url) == 0o600)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == ["configuration.json"])
    }

    @Test func aFailedWriteThrowsAndLeavesTheOldFile() throws {
        let dir = try folder()
        let url = dir.appendingPathComponent("configuration.json")
        try ProtectedFile.write(Data("saved".utf8), to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            try? FileManager.default.removeItem(at: dir)
        }
        #expect(throws: ProtectedFile.WriteError.self) { try ProtectedFile.write(Data("new".utf8), to: url) }
        #expect(try Data(contentsOf: url) == Data("saved".utf8))
    }

    @Test func aMissingFolderThrows() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("missing-\(UUID().uuidString)/configuration.json")
        #expect(throws: ProtectedFile.WriteError.self) { try ProtectedFile.write(Data("x".utf8), to: url) }
    }

    @Test func anUnsavedConfigurationIsNamedAsSuch() {
        let fault = ConfigurationFault(kind: .notSaved, reason: "No space left on device", digest: "abc")
        #expect(fault.summary == "Rules applied but not saved, they would not survive a restart: No space left on device")
        var watch = ConfigurationWatch()
        watch.sent(Data("update".utf8), at: Date(timeIntervalSince1970: 0))
        watch.reported(ConfigurationFault(kind: .notSaved, reason: "full", digest: ConfigurationWatch.digest(of: Data("update".utf8))))
        let resends = watch.heard(digest: "older", at: Date(timeIntervalSince1970: 60))
        #expect(resends)
    }

    @Test func leftoversOfAnInterruptedWriteAreRemovedAndNothingElse() throws {
        let dir = try folder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let keep = ["configuration.json", ".hidden", ".configuration.json.notauuid", "dns.json"]
        let leftover = ".configuration.json.\(UUID().uuidString)"
        for name in keep + [leftover] { FileManager.default.createFile(atPath: dir.appendingPathComponent(name).path, contents: Data()) }
        #expect(ProtectedFile.removeLeftovers(in: dir) == 1)
        #expect(Set(try FileManager.default.contentsOfDirectory(atPath: dir.path)) == Set(keep))
        #expect(ProtectedFile.removeLeftovers(in: dir.appendingPathComponent("missing")) == 0)
    }
}
