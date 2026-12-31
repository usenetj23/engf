import Foundation
import Testing
@testable import ENGFCore

@Suite("Programs whose signature was checked")
struct CheckedProgramsTests {
    private func folder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("checked-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    @Test func aProgramIsCheckedAgainOnlyWhenItChangedOrAfterAnHour() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("tool"), other = folder.appendingPathComponent("other")
        for place in [file, other] { try Data("good".utf8).write(to: place) }
        let programs = CheckedPrograms(), start = ContinuousClock.now
        var checks = 0
        func look(_ place: URL, after seconds: Int = 0, _ kind: CodeSigning.Kind = .developerID) -> CodeSigning.Kind {
            programs.signing(of: place.path, now: start + .seconds(seconds)) { checks += 1; return CodeSigning(kind: kind) }.kind
        }
        #expect(look(file) == .developerID && checks == 1)
        #expect(look(file, after: 3599, .adHoc) == .developerID && checks == 1)
        #expect(look(other, .adHoc) == .adHoc && checks == 2, "each path for itself")
        #expect(look(file, after: 3600, .appleSystem) == .appleSystem && checks == 3)

        let before = try #require(try FileManager.default.attributesOfItem(atPath: file.path)[.modificationDate] as? Date)
        Thread.sleep(forTimeInterval: 0.02)
        try Data("evil".utf8).write(to: file)
        try FileManager.default.setAttributes([.modificationDate: before], ofItemAtPath: file.path)
        #expect(look(file, after: 3601, .adHoc) == .adHoc && checks == 4)
    }

    @Test func whatMayBeWrongIsNotKept() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("tool"), programs = CheckedPrograms()
        try Data("good".utf8).write(to: file)
        #expect(programs.signing(of: file.path) { CodeSigning(kind: .unsigned) }.kind == .unsigned)
        #expect(programs.signing(of: file.path) {
            try? Data("other".utf8).write(to: file)
            return CodeSigning(kind: .developerID)
        }.kind == .developerID)
        #expect(programs.signing(of: file.path) { CodeSigning(kind: .adHoc) }.kind == .adHoc)
        #expect(programs.signing(of: folder.path + "/missing") { CodeSigning(kind: .adHoc) }.kind == .adHoc)
        #expect(programs.signing(of: folder.path + "/missing") { CodeSigning(kind: .unsigned) }.kind == .unsigned)
    }

    @Test(arguments: ["Info.plist", "_CodeSignature/CodeResources"]) func aChangedBundleIsCheckedAgain(_ changed: String) throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let contents = folder.appendingPathComponent("Some.bundle/Contents")
        for place in ["MacOS", "_CodeSignature"] {
            try FileManager.default.createDirectory(at: contents.appendingPathComponent(place), withIntermediateDirectories: true)
        }
        let tool = contents.appendingPathComponent("MacOS/tool"), programs = CheckedPrograms()
        for place in ["MacOS/tool", "Info.plist", "_CodeSignature/CodeResources"] { try Data([1]).write(to: contents.appendingPathComponent(place)) }
        #expect(programs.signing(of: tool.path) { CodeSigning(kind: .developerID) }.kind == .developerID)
        #expect(programs.signing(of: tool.path) { CodeSigning(kind: .adHoc) }.kind == .developerID)
        try Data([1, 2]).write(to: contents.appendingPathComponent(changed))
        #expect(programs.signing(of: tool.path) { CodeSigning(kind: .adHoc) }.kind == .adHoc)
    }
}
