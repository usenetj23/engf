import Foundation
import OSLog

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
        public var entries: BlocklistEntries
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
        var entries: BlocklistEntries
    }

    private let lock = NSLock()
    private var lists: [UUID: Stored] = [:]
    private let directory: URL?
    private var savesFiles = true
    private var unsaved: Set<UUID> = []
    private var reportedUnsaved: Set<UUID> = []
    private var missing: Set<UUID> = []
    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "blocklists")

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
            for id in unsaved { if let stored = lists[id] { save(stored) } }
            var configuration = update.configuration
            for i in configuration.blocklists.indices {
                let list = configuration.blocklists[i]
                guard let stored = lists[list.id], stored.version.updatedAt == list.updatedAt else { return nil }
                configuration.blocklists[i].entries = stored.entries
            }
            forget(keeping: Set(configuration.blocklists.map(\.id)))
            missing.removeAll()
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
                } else {
                    missing.insert(list.id)
                }
            }
            return configuration
        }
    }

    public func storageFault(in configuration: FilterConfiguration, now: Date = Date()) -> ConfigurationFault? {
        lock.withLock {
            let fresh = unsaved.subtracting(reportedUnsaved).subtracting(missing)
            defer { missing.removeAll(); reportedUnsaved.formUnion(fresh) }
            let names = { (ids: Set<UUID>) in configuration.blocklists.filter { ids.contains($0.id) }.map(\.name).sorted() }
            let empty = names(missing), notSaved = names(fresh)
            guard !empty.isEmpty || !notSaved.isEmpty else { return nil }
            var parts: [String] = []
            if !empty.isEmpty { parts.append("no stored entries for \(empty.joined(separator: ", ")), blocking nothing until eNGF sends them again") }
            if !notSaved.isEmpty { parts.append("\(notSaved.joined(separator: ", ")) could not be saved and will be missing after a restart") }
            return ConfigurationFault(kind: empty.isEmpty ? .blocklistsUnsaved : .blocklistsMissing, reason: parts.joined(separator: "; "), at: now)
        }
    }

    public func forgetAll() {
        lock.withLock {
            lists.removeAll()
            unsaved.removeAll()
            reportedUnsaved.removeAll()
            missing.removeAll()
            savesFiles = false
        }
    }

    private func save(_ stored: Stored) {
        guard savesFiles, let directory else { return }
        let id = stored.version.id
        let url = directory.appendingPathComponent("\(id.uuidString).json")
        do {
            guard let data = FilterIPC.encode(stored) else { throw CocoaError(.fileWriteUnknown) }
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            try ProtectedFile.write(data, to: url)
            unsaved.remove(id)
            reportedUnsaved.remove(id)
        } catch let error as ProtectedFile.WriteError {
            unsaved.insert(id)
            Self.log.error("blocklist \(id.uuidString, privacy: .public) not saved: \(error.reason, privacy: .public)")
        } catch {
            unsaved.insert(id)
            Self.log.error("blocklist \(id.uuidString, privacy: .public) not saved: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func forget(keeping ids: Set<UUID>) {
        for id in lists.keys where !ids.contains(id) {
            lists[id] = nil
            unsaved.remove(id)
            reportedUnsaved.remove(id)
            if let directory { try? FileManager.default.removeItem(at: directory.appendingPathComponent("\(id.uuidString).json")) }
        }
    }
}
