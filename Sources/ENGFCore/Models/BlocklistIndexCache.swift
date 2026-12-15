import Foundation

public final class BlocklistIndexCache: @unchecked Sendable {
    public static let shared = BlocklistIndexCache()

    private struct Entry { let versions: [BlocklistVersion]; weak var index: BlocklistIndex? }
    private let lock = NSLock()
    private var entries: [Entry] = []
    private var built = 0

    public init() {}

    public var buildCount: Int { lock.withLock { built } }

    public func index(for lists: [Blocklist]) -> BlocklistIndex {
        let versions = lists.map(\.version)
        return lock.withLock {
            entries.removeAll { $0.index == nil }
            if let hit = entries.first(where: { $0.versions == versions })?.index { return hit }
            let index = BlocklistIndex(lists: lists)
            built += 1
            entries.append(Entry(versions: versions, index: index))
            return index
        }
    }

    public func existing(for versions: [BlocklistVersion]) -> BlocklistIndex? {
        lock.withLock { entries.first(where: { $0.versions == versions })?.index }
    }
}
