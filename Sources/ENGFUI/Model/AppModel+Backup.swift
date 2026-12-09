import Foundation
import ENGFCore

extension AppModel {
    public func backupData() async throws -> Data {
        await flushPersistence()
        return try await store.backup().encoded()
    }

    public func restoreBackup(_ backup: SettingsBackup) async throws {
        guard permitsChange(by: .user) else { return }
        let before = try await backupData()
        if let folder = store.url?.deletingLastPathComponent() {
            let file = folder.appendingPathComponent("before-restore.json")
            try before.write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        }
        await flushPersistence()
        persistenceClosed = true
        do {
            try await store.restore(backup)
        } catch {
            persistenceClosed = false
            throw error
        }
    }
}
