import Foundation

public enum BlocklistParser {
    public struct Result: Sendable, Equatable {
        public var entries: BlocklistEntries
        public var rejectedLines: Int
        public var duplicates: Int
        public var isOverLimit = false
        public var refreshInterval: TimeInterval? = nil
        public var etag: String? = nil
        public var lastModified: String? = nil
    }

    public static let maxBytes = FilterLimits.listBytes
    public static let maxEntries = FilterLimits.entriesParsedPerList

    public static func parse(_ text: String, maxEntries: Int = BlocklistParser.maxEntries, csvColumn: Int? = nil) -> Result {
        var text = text
        return text.withUTF8 { parse($0, maxEntries: maxEntries, csvColumn: csvColumn) }
    }

    public static func parse(_ data: Data, maxEntries: Int = BlocklistParser.maxEntries, csvColumn: Int? = nil) -> Result {
        data.withUnsafeBytes { parse($0.bindMemory(to: UInt8.self), maxEntries: maxEntries, csvColumn: csvColumn) }
    }

    private static func parse(_ text: UnsafeBufferPointer<UInt8>, maxEntries: Int, csvColumn: Int?) -> Result {
        let texts = TextList()
        let read = texts.readBlocklist(text, maximum: maxEntries, column: csvColumn)
        var entries = BlocklistEntries(texts: texts), rejected = Int(read.rejected)
        if read.foreign_urls > 0 {
            let isWritten = { (entry: BlocklistEntry) in entry.kind != .url || entry.value.utf8.allSatisfy { $0 < 0x80 } || URL(string: entry.value)?.host != nil }
            let kept = entries.filter(isWritten)
            rejected += entries.count - kept.count
            if kept.count < entries.count { entries = BlocklistEntries(kept) }
        }
        return Result(entries: entries, rejectedLines: rejected, duplicates: Int(read.duplicates),
                      isOverLimit: read.is_over_limit, refreshInterval: read.interval > 0 ? read.interval : nil)
    }
}

extension BlocklistParser.Result {
    public func keepingReachable() throws(BlocklistDownload.Failure) -> Self {
        var result = self
        let reach = RuleGroupReach(entries).entries
        guard !reach.contains(.tooMuchTogether) else { throw .coversTooMuch }
        let kept = zip(entries, reach).filter { $0.1 == .fine }.map(\.0)
        result.rejectedLines += entries.count - kept.count
        guard !kept.isEmpty || entries.isEmpty else { throw .empty(rejectedLines: result.rejectedLines) }
        result.entries = BlocklistEntries(kept)
        return result
    }
}

extension BlocklistEntries {
    public var withoutTooBroad: BlocklistEntries { BlocklistEntries(zip(self, RuleGroupReach(self).entries).filter { $0.1 != .tooBroad }.map(\.0)) }

    public var areReachable: Bool { RuleGroupReach(self).entries.allSatisfy { $0 == .fine } }
}
