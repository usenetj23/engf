import ENGFRust
import Foundation

public struct ConfigurationSnapshot: Sendable, Codable, Identifiable {
    public var id: UUID
    public var name: String
    public var createdAt: Date
    public var backup: SettingsBackup
    public var source: [ConfigurationSource]?
    public var note: String?
    public var fingerprint: String?
    public var omittedEntries: [UUID: String]?

    public init(id: UUID = UUID(), name: String, createdAt: Date = Date(), backup: SettingsBackup,
                source: [ConfigurationSource]? = nil, note: String? = nil, fingerprint: String? = nil,
                omittedEntries: [UUID: String]? = nil) {
        self.id = id; self.name = name; self.createdAt = createdAt; self.backup = backup
        self.source = source; self.note = note; self.fingerprint = fingerprint; self.omittedEntries = omittedEntries
    }

    public struct Header: Sendable, Codable, Identifiable, Equatable {
        public var id: UUID
        public var name: String
        public var createdAt: Date
        public var source: [ConfigurationSource]?
        public var note: String?
        public var fingerprint: String?

        public init(id: UUID, name: String, createdAt: Date, source: [ConfigurationSource]? = nil, note: String? = nil,
                    fingerprint: String? = nil) {
            self.id = id; self.name = name; self.createdAt = createdAt; self.source = source; self.note = note
            self.fingerprint = fingerprint
        }

        public var isAutomatic: Bool { source != nil }
    }

    public var header: Header {
        Header(id: id, name: name, createdAt: createdAt, source: source, note: note, fingerprint: fingerprint)
    }
}

public struct ConfigurationSnapshots: Sendable {
    public static let limit = 50
    private static let snapshotPrefix = "Snapshot "

    public let folder: URL
    public let limit: Int
    public let retention: ConfigurationRetention
    private let prefix: String

    public init(folder: URL, limit: Int = ConfigurationSnapshots.limit) {
        self.folder = folder; self.limit = limit; self.retention = ConfigurationRetention(count: limit); self.prefix = Self.snapshotPrefix
    }

    init(folder: URL, prefix: String, retention: ConfigurationRetention) {
        self.folder = folder; self.limit = retention.count; self.retention = retention; self.prefix = prefix
    }

    func file(_ id: UUID) -> URL { folder.appendingPathComponent("\(prefix)\(id.uuidString).json") }

    @discardableResult
    public func save(name: String, backup: SettingsBackup, now: Date = Date()) throws -> ConfigurationSnapshot {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let snapshot = ConfigurationSnapshot(name: trimmed.isEmpty ? stored("Snapshot") : trimmed, createdAt: now, backup: backup)
        try write(snapshot, now: now)
        return snapshot
    }

    @discardableResult
    public func write(_ snapshot: ConfigurationSnapshot, now: Date, keeping: Set<UUID> = []) throws -> Data {
        let files = FileManager.default
        try files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let url = file(snapshot.id)
        let data = try ArchiveFile(snapshot).written
        try data.write(to: url, options: .atomic)
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        for id in retention.expired(list(), now: now, keeping: keeping) where id != snapshot.id { delete(id) }
        return data
    }

    public func list() -> [ConfigurationSnapshot.Header] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        let headers = names.filter { $0.hasPrefix(prefix) && $0.hasSuffix(".json") }.compactMap { name -> ConfigurationSnapshot.Header? in
            guard let data = try? Data(contentsOf: folder.appendingPathComponent(name), options: .mappedIfSafe) else { return nil }
            return ArchiveFile.header(data)
        }
        return headers.sorted { $0.createdAt > $1.createdAt }
    }

    public func load(_ id: UUID) throws -> ConfigurationSnapshot {
        try Self.decode(try data(of: id))
    }

    public func whole(_ id: UUID) -> Data? {
        guard let data = try? data(of: id), (try? Self.decode(data)) != nil else { return nil }
        return data
    }

    public func data(of id: UUID) throws -> Data { try Data(contentsOf: file(id), options: .mappedIfSafe) }

    public static func decode(_ data: Data) throws -> ConfigurationSnapshot {
        do {
            let file = try ArchiveFile.read(.snapshot, data)
            var snapshot = try file.known(ConfigurationSnapshot.self)
            file.fill(&snapshot.backup)
            return snapshot
        } catch let refusal as ArchiveFile.Refusal { throw SettingsBackup.ReadError(refusal) }
    }

    public func delete(_ id: UUID) { try? FileManager.default.removeItem(at: file(id)) }
}

public struct ConfigurationRetention: Sendable, Equatable {
    public var count: Int
    public var maxAge: TimeInterval?
    public var minimumKept: Int

    public init(count: Int, maxAge: TimeInterval? = nil, minimumKept: Int = 0) {
        self.count = count; self.maxAge = maxAge; self.minimumKept = minimumKept
    }

    public func expired(_ headers: [ConfigurationSnapshot.Header], now: Date, keeping: Set<UUID> = []) -> [UUID] {
        let made = headers.map(\.createdAt.timeIntervalSinceReferenceDate), held = headers.map { keeping.contains($0.id) }
        var gone = [Bool](repeating: false, count: headers.count)
        engf_copies_expired(made, held, &gone, headers.count, max(0, count), maxAge ?? .nan, max(0, minimumKept), now.timeIntervalSinceReferenceDate)
        return zip(headers, gone).compactMap { $1 ? $0.id : nil }
    }
}
