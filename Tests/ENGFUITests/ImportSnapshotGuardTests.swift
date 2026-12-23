import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Import keeps a snapshot first")
struct ImportSnapshotGuardTests {
    private func model(in folder: URL) throws -> AppModel {
        AppModel(store: try Store(location: .file(folder.appendingPathComponent("test.sqlite"))))
    }

    private func tempFolder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-import-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    @Test func replaceDoesNotRunWithoutItsSnapshot() async throws {
        let folder = try tempFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let m = try model(in: folder)
        m.groups = [RuleGroup(name: "Mine")]
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("kept.example")), groupID: m.groups[0].id))
        let file = try m.exportRulesJSON()
        let before = m.rules.map(\.id)
        try Data().write(to: folder.appendingPathComponent("Snapshots"))

        await #expect(throws: (any Error).self) { try await m.importRulesAfterSnapshot(from: file, mode: .replace) }
        #expect(m.rules.map(\.id) == before)

        let (_, problem) = try await m.importRulesAfterSnapshot(from: file, mode: .merge)
        #expect(problem != nil, "a merge only adds, so it runs and says there is no snapshot")
    }

    @Test func replaceRunsOnceTheSnapshotIsSaved() async throws {
        let folder = try tempFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let m = try model(in: folder)
        m.groups = [RuleGroup(name: "Mine")]
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("kept.example")), groupID: m.groups[0].id))
        let file = try m.exportRulesJSON()
        let (_, problem) = try await m.importRulesAfterSnapshot(from: file, mode: .replace)
        #expect(problem == nil)
        #expect(m.snapshotLibrary?.list().contains { $0.name == "Before import" } == true)
    }
}
