import Foundation

public struct ConfigurationSnapshot: Sendable, Codable, Identifiable {
    public var id: UUID
    public var name: String
    public var createdAt: Date
    public var backup: SettingsBackup

    public init(id: UUID = UUID(), name: String, createdAt: Date = Date(), backup: SettingsBackup) {
        self.id = id; self.name = name; self.createdAt = createdAt; self.backup = backup
    }

    public struct Header: Sendable, Codable, Identifiable, Equatable {
        public var id: UUID
        public var name: String
        public var createdAt: Date
    }
}

public struct ConfigurationSnapshots: Sendable {
    public static let limit = 50
    private static let prefix = "Snapshot "

    public let folder: URL
    public let limit: Int

    public init(folder: URL, limit: Int = ConfigurationSnapshots.limit) { self.folder = folder; self.limit = limit }

    private func file(_ id: UUID) -> URL { folder.appendingPathComponent("\(Self.prefix)\(id.uuidString).json") }

    private static var encoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }

    private static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return decoder
    }

    @discardableResult
    public func save(name: String, backup: SettingsBackup, now: Date = Date()) throws -> ConfigurationSnapshot {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let snapshot = ConfigurationSnapshot(name: trimmed.isEmpty ? "Snapshot" : trimmed, createdAt: now, backup: backup)
        let files = FileManager.default
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let url = file(snapshot.id)
        try Self.encoder.encode(snapshot).write(to: url, options: .atomic)
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        for old in list().dropFirst(limit) { delete(old.id) }
        return snapshot
    }

    public func list() -> [ConfigurationSnapshot.Header] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        let headers = names.filter { $0.hasPrefix(Self.prefix) && $0.hasSuffix(".json") }.compactMap { name -> ConfigurationSnapshot.Header? in
            guard let data = try? Data(contentsOf: folder.appendingPathComponent(name), options: .mappedIfSafe) else { return nil }
            return try? Self.decoder.decode(ConfigurationSnapshot.Header.self, from: data)
        }
        return headers.sorted { $0.createdAt > $1.createdAt }
    }

    public func load(_ id: UUID) throws -> ConfigurationSnapshot {
        let data = try Data(contentsOf: file(id), options: .mappedIfSafe)
        let snapshot = try Self.decoder.decode(ConfigurationSnapshot.self, from: data)
        guard snapshot.backup.version <= SettingsBackup.currentVersion else { throw SettingsBackup.ReadError.newer }
        return snapshot
    }

    public func delete(_ id: UUID) { try? FileManager.default.removeItem(at: file(id)) }
}
