import Foundation

public struct BlocklistDiff: Sendable, Hashable {
    public let added: [String]
    public let removed: [String]

    public init(old: BlocklistEntries, new: BlocklistEntries) {
        let oldValues = Set(old.map(\.value)), newValues = Set(new.map(\.value))
        added = newValues.subtracting(oldValues).sorted()
        removed = oldValues.subtracting(newValues).sorted()
    }

    public var isEmpty: Bool { added.isEmpty && removed.isEmpty }
}

public struct PendingBlocklistUpdate: Sendable, Codable, Equatable {
    public var listID: UUID
    public var entries: BlocklistEntries
    public var rejectedLines: Int
    public var refreshInterval: TimeInterval?
    public var etag: String?
    public var lastModified: String?
    public var receivedAt: Date

    public init(listID: UUID, result: BlocklistParser.Result, receivedAt: Date) {
        self.listID = listID
        entries = result.entries
        rejectedLines = result.rejectedLines
        refreshInterval = result.refreshInterval
        etag = result.etag
        lastModified = result.lastModified
        self.receivedAt = receivedAt
    }

    public func keepingReachable() throws(BlocklistDownload.Failure) -> Self {
        let safe = try BlocklistParser.Result(entries: entries, rejectedLines: rejectedLines, duplicates: 0).keepingReachable()
        var result = self
        result.entries = safe.entries
        result.rejectedLines = safe.rejectedLines
        return result
    }
}

public struct PendingBlocklistStore: Sendable {
    public let directory: URL
    public init(directory: URL) { self.directory = directory }

    private func file(_ id: UUID) -> URL { directory.appendingPathComponent("\(id.uuidString).json") }

    public func save(_ update: PendingBlocklistUpdate) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try JSONEncoder().encode(update).write(to: file(update.listID), options: .atomic)
    }

    public func load(_ id: UUID) -> PendingBlocklistUpdate? {
        guard let data = try? Data(contentsOf: file(id)) else { return nil }
        return try? JSONDecoder().decode(PendingBlocklistUpdate.self, from: data)
    }

    public func remove(_ id: UUID) {
        try? FileManager.default.removeItem(at: file(id))
    }

    public func pendingIDs() -> [UUID] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        return names.compactMap { name in
            name.hasSuffix(".json") ? UUID(uuidString: String(name.dropLast(5))) : nil
        }
    }
}

public struct BlocklistAppImpact: Sendable, Hashable, Identifiable {
    public struct Target: Sendable, Hashable { public let name: String; public let connections: Int }
    public var id: String { appID }
    public let appID: String
    public let appName: String
    public let connections: Int
    public let targets: [Target]
}

public enum BlocklistImpact {
    public static func newlyBlocked(old: BlocklistEntries, new: BlocklistEntries, log: [LogEntry]) -> [BlocklistAppImpact] {
        let before = BlocklistIndex(lists: [Blocklist(name: "", source: .imported(path: ""), entries: old)])
        return newlyBlocked(before: before, old: old, new: new, log: log)
    }

    public static func newlyBlocked(before: BlocklistIndex, old: BlocklistEntries, new: BlocklistEntries,
                                    log: [LogEntry]) -> [BlocklistAppImpact] {
        let diff = BlocklistDiff(old: old, new: new)
        guard !diff.added.isEmpty else { return [] }
        let after = BlocklistIndex(lists: [Blocklist(name: "", source: .imported(path: ""), entries: new)])
        var apps: [String: (name: String, count: Int, targets: [String: Int])] = [:]
        for entry in log where entry.action == .allow && entry.direction == .outgoing {
            let host = entry.host.isEmpty ? nil : entry.host
            let ip = entry.ip.isEmpty ? nil : entry.ip
            guard host != nil || ip != nil, after.match(host: host, ip: ip) != nil,
                  before.match(host: host, ip: ip) == nil else { continue }
            var app = apps[entry.appID] ?? (entry.appName, 0, [:])
            app.count += 1
            app.targets[host ?? ip ?? "", default: 0] += 1
            apps[entry.appID] = app
        }
        return apps.map { id, app in
            BlocklistAppImpact(appID: id, appName: app.name, connections: app.count,
                               targets: app.targets.map { .init(name: $0.key, connections: $0.value) }
                                   .sorted { ($0.connections, $1.name) > ($1.connections, $0.name) })
        }
        .sorted { ($0.connections, $1.appName) > ($1.connections, $0.appName) }
    }
}
