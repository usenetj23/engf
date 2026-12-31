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

public struct TakenUpdate: Sendable {
    public let configuration: FilterConfiguration
    let reading: FilterReading
}
