import Foundation
import ENGFCore

extension AppModel {
    public var snapshotLibrary: ConfigurationSnapshots? {
        store.url.map { ConfigurationSnapshots(folder: $0.deletingLastPathComponent().appendingPathComponent("Snapshots", isDirectory: true)) }
    }

    public func saveSnapshot(name: String) async throws {
        guard let library = snapshotLibrary else { return }
        await flushPersistence()
        try requireSavedSetup()
        let backup = try await store.backup()
        try await Task.detached(priority: .utility) { _ = try library.save(name: name, backup: backup) }.value
    }

    public func importRulesAfterSnapshot(from data: Data, mode: RulesImportMode) async throws -> (summary: RulesImportSummary, snapshotProblem: String?) {
        try requireUnlocked(for: mode)
        var problem: String?
        if snapshotLibrary == nil {
            problem = tr("there is no folder for snapshots")
        } else {
            do { try await saveSnapshot(name: stored("Before import")) } catch { problem = error.localizedDescription }
        }
        if let problem, mode == .replace {
            throw Self.blocklistError(5, tr("The snapshot to undo it could not be saved (\(problem))."))
        }
        return (try importRules(from: data, mode: mode), problem)
    }

    func currentSetup() async throws -> SettingsBackup {
        await flushPersistence()
        return try await store.backup()
    }

    @discardableResult
    func restoreRule(_ id: UUID, from backup: SettingsBackup) -> Bool {
        guard permitsChange(by: .user), var rule = backup.rules.first(where: { $0.id == id }) else { return false }
        if !groups.contains(where: { $0.id == rule.groupID }) {
            guard let fallback = defaultGroup else { fail(tr("Can’t restore the rule"), tr("There is no rule group to put it in.")); return false }
            rule.groupID = fallback.id
        }
        if let current = self.rule(id: id) {
            rule.matchCount = current.matchCount; rule.lastMatchedAt = current.lastMatchedAt
            updateRule(rule)
            return true
        }
        return addRule(rule) != nil
    }
}
