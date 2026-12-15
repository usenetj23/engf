import Foundation

public struct BlocklistVersion: Sendable, Hashable, Codable {
    public var id: UUID
    public var updatedAt: Date
    public var count: Int

    public init(id: UUID, updatedAt: Date, count: Int) {
        self.id = id; self.updatedAt = updatedAt; self.count = count
    }
}

extension Blocklist {
    public var version: BlocklistVersion { BlocklistVersion(id: id, updatedAt: updatedAt, count: entries.count) }
}

public struct ConfigurationUpdate: Sendable, Codable {
    public static let maximumBytes = FilterLimits.updateBytes

    public struct Content: Sendable, Codable {
        public var version: BlocklistVersion
        public var entries: [BlocklistEntry]
    }

    public var configuration: FilterConfiguration
    public var contents: [Content]
}

public struct BlocklistShipping: Sendable {
    private var sent: Set<BlocklistVersion> = []

    public init() {}

    public mutating func update(for configuration: FilterConfiguration) -> ConfigurationUpdate {
        var stripped = configuration
        var contents: [ConfigurationUpdate.Content] = []
        for i in stripped.blocklists.indices {
            let list = stripped.blocklists[i]
            if !sent.contains(list.version) {
                contents.append(.init(version: list.version, entries: list.entries))
            }
            stripped.blocklists[i].entries = []
            stripped.blocklists[i].feedAuth = nil
        }
        sent = Set(configuration.blocklists.map(\.version))
        return ConfigurationUpdate(configuration: stripped, contents: contents)
    }

    public mutating func reset() { sent.removeAll() }
}

public final class BlocklistContentStore: @unchecked Sendable {
    private struct Stored: Codable {
        var version: BlocklistVersion
        var entries: [BlocklistEntry]
    }

    private let lock = NSLock()
    private var lists: [UUID: Stored] = [:]
    private let directory: URL?
    private var savesFiles = true

    public init(directory: URL?) {
        self.directory = directory
        guard let directory else { return }
        let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for file in files where file.pathExtension == "json" {
            guard let data = try? Data(contentsOf: file), let stored = FilterIPC.decode(Stored.self, from: data) else { continue }
            lists[stored.version.id] = stored
        }
    }

    public func merge(_ update: ConfigurationUpdate) -> FilterConfiguration? {
        lock.withLock {
            if !savesFiles {
                savesFiles = true
                for stored in lists.values { save(stored) }
            }
            for content in update.contents where lists[content.version.id]?.version != content.version {
                let stored = Stored(version: content.version, entries: content.entries)
                lists[content.version.id] = stored
                save(stored)
            }
            var configuration = update.configuration
            for i in configuration.blocklists.indices {
                let list = configuration.blocklists[i]
                guard let stored = lists[list.id], stored.version.updatedAt == list.updatedAt else { return nil }
                configuration.blocklists[i].entries = stored.entries
            }
            forget(keeping: Set(configuration.blocklists.map(\.id)))
            return configuration
        }
    }

    public func fill(_ saved: FilterConfiguration) -> FilterConfiguration {
        lock.withLock {
            var configuration = saved
            for i in configuration.blocklists.indices {
                let list = configuration.blocklists[i]
                if !list.entries.isEmpty {
                    if lists[list.id]?.version != list.version {
                        let stored = Stored(version: list.version, entries: list.entries)
                        lists[list.id] = stored
                        save(stored)
                    }
                } else if let stored = lists[list.id], stored.version.updatedAt == list.updatedAt {
                    configuration.blocklists[i].entries = stored.entries
                }
            }
            return configuration
        }
    }

    public func forgetAll() {
        lock.withLock {
            lists.removeAll()
            savesFiles = false
        }
    }

    private func save(_ stored: Stored) {
        guard savesFiles, let directory, let data = FilterIPC.encode(stored) else { return }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let url = directory.appendingPathComponent("\(stored.version.id.uuidString).json")
        try? data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func forget(keeping ids: Set<UUID>) {
        for id in lists.keys where !ids.contains(id) {
            lists[id] = nil
            if let directory { try? FileManager.default.removeItem(at: directory.appendingPathComponent("\(id.uuidString).json")) }
        }
    }
}
