import Foundation
import ENGFCore

extension AppModel {
    nonisolated static let dailyBackupsKept = 7
    private nonisolated static let dailyBackupPrefix = "eNGF Backup "

    public var dailyBackupsFolder: URL? {
        store.url?.deletingLastPathComponent().appendingPathComponent("Backups", isDirectory: true)
    }

    private static let backedUpKeys = Set(SettingsBackup.keys + [StoreKey.appSettings])

    func keepDailyBackupIfDue(now: Date) {
        guard settings.keepDailyBackups, isLoaded, !persistenceClosed, !rowsSkippedAtLoad,
              Self.backedUpKeys.isDisjoint(with: unreadableSettingKeys), let folder = dailyBackupsFolder else { return }
        let day = now.formatted(Date.ISO8601FormatStyle(timeZone: .current).year().month().day())
        guard day != dailyBackupDay else { return }
        dailyBackupDay = day
        let file = folder.appendingPathComponent("\(Self.dailyBackupPrefix)\(day).json")
        dailyBackupTask = Task {
            guard !FileManager.default.fileExists(atPath: file.path) else { return }
            do {
                await flushPersistence()
                try requireSavedSetup()
                let backup = try await store.backup()
                try await Task.detached(priority: .utility) { try Self.write(backup, to: file) }.value
            } catch {
                dailyBackupDay = nil
                log.error("Daily backup failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    private nonisolated static func write(_ backup: SettingsBackup, to file: URL) throws {
        let files = FileManager.default
        let folder = file.deletingLastPathComponent()
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try backup.encoded().write(to: file, options: .atomic)
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        let copies = try files.contentsOfDirectory(atPath: folder.path).filter { $0.hasPrefix(dailyBackupPrefix) }.sorted()
        for name in copies.dropLast(dailyBackupsKept) { try files.removeItem(at: folder.appendingPathComponent(name)) }
    }

    public func backupData() async throws -> Data {
        try requireReadableStore()
        await flushPersistence()
        try requireSavedSetup()
        return try await store.backup().encoded()
    }

    public func keyedBackupData(password: String) async throws -> Data {
        guard !isSettingsLocked else { throw KeyedBackupFile.Failure.locked }
        try requireReadableStore()
        await flushPersistence()
        try requireSavedSetup()
        var backup = try await store.backup()
        backup.settings = settings
        var feedKeys: [UUID: String] = [:]
        for list in backup.blocklists { if let key = feedCredentials.apiKey(for: list.id), !key.isEmpty { feedKeys[list.id] = key } }
        var aiKeys: [UUID: String] = [:]
        for provider in AIProvider.allCases where provider.needsKey {
            if let key = aiCredentials.apiKey(for: Self.keyID(provider)), !key.isEmpty { aiKeys[Self.keyID(provider)] = key }
        }
        let keyed = KeyedBackup(backup: backup, feedKeys: feedKeys, aiKeys: aiKeys.isEmpty ? nil : aiKeys)
        return try await Task.detached(priority: .userInitiated) { try KeyedBackupFile.seal(keyed, password: password) }.value
    }

    @discardableResult
    public func restoreKeyedBackup(_ keyed: KeyedBackup, takingEverything: Bool) async throws -> [String] {
        try await restoreBackup(keyed.backup, takingEverything: takingEverything)
        guard takingEverything, isRestored else { return [] }
        var refused: [String] = []
        let lists = Dictionary(keyed.backup.blocklists.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        for (listID, key) in keyed.feedKeys {
            do { try feedCredentials.setAPIKey(key, for: listID) } catch { refused.append(lists[listID] ?? tr("a blocklist feed")) }
        }
        for (id, key) in keyed.aiKeys ?? [:] {
            do { try aiCredentials.setAPIKey(key, for: id) } catch {
                refused.append(AIProvider.allCases.first { Self.keyID($0) == id }.map(\.title) ?? tr("an AI provider"))
            }
        }
        return refused
    }

    public func restoreBackup(_ backup: SettingsBackup, takingEverything: Bool = false,
                              source: ConfigurationSource = .restore) async throws {
        guard permitsChange(by: .user) else { return }
        if let storeProblem { throw storeProblem }
        var backup = backup
        backup.rules = backup.rules.map(Scanners.chosen)
        if storeUnreadable {
            if let folder = store.url?.deletingLastPathComponent() {
                let file = folder.appendingPathComponent("before-restore.sqlite")
                try await store.copyDatabase(to: file)
            }
        } else {
            try await saveSnapshot(name: stored("Before restore"))
            let before = try await backupData()
            if let folder = store.url?.deletingLastPathComponent() {
                let file = folder.appendingPathComponent("before-restore.json")
                try before.write(to: file, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            }
        }
        await flushPersistence()
        persistenceClosed = true
        do {
            try await store.restore(backup, takingEverything: takingEverything, withoutCopy: storeUnreadable)
        } catch {
            persistenceClosed = storeUnreadable
            throw error
        }
        isRestored = true
        for id in Set(stagedStore.pendingIDs()).union(stagings.keys) { discardStagedUpdate(id) }
        if source == .rollback {
            do {
                for key in ConfigurationFingerprint.protectionKeys { try await store.setSetting(key, backup.values[key] ?? "") }
            } catch {
                auditLog?.append("changed while closed", "The protection switches were not put back: \(error.localizedDescription)")
            }
        }
        closedChangeAlert = nil
        closedChangeVersionID = nil
        if storeUnreadable { configurationSealStore?.removeAPIKey(for: ConfigurationSeal.account) }
        await sealConfiguration(source: source)
    }
}
