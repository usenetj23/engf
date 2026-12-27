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
    public static let maxLineBytes = 4_096
    public static let maxURLBytes = 2_048

    static let hostsFileTargets: Set<String> = [
        "0.0.0.0", "127.0.0.1", "255.255.255.255", "::", "::1", "fe80::1%lo0", "ff00::0", "ff02::1", "ff02::2", "ff02::3",
    ]
    static let hostsFileLocalNames: Set<String> = [
        "0.0.0.0", "broadcasthost", "local", "localhost", "localhost.localdomain",
        "ip6-allhosts", "ip6-allnodes", "ip6-allrouters", "ip6-localhost", "ip6-localnet", "ip6-loopback", "ip6-mcastprefix",
    ]

    private enum Line {
        case nothing
        case refused
        case names([String])
    }

    public static func parse(_ text: String, maxEntries: Int = BlocklistParser.maxEntries, csvColumn: Int? = nil) -> Result {
        var collected = Collected(limit: maxEntries)
        for line in text.split(whereSeparator: \.isNewline) {
            guard line.utf8.count <= maxLineBytes else { collected.rejected += 1; continue }
            let read = csvColumn.map { feedLine(line, column: $0) } ?? listLine(line)
            switch read {
            case .nothing: continue
            case .refused: collected.rejected += 1
            case .names(let names):
                guard collected.take(names) else { return collected.result(isOverLimit: true) }
            }
        }
        return collected.result(isOverLimit: false)
    }

    private static func feedLine(_ line: Substring, column: Int) -> Line {
        let fields = line.split(separator: ",", omittingEmptySubsequences: false)
        guard fields.indices.contains(column) else { return .refused }
        let value = fields[column].trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        if value.isEmpty || value.hasPrefix("#") { return .nothing }
        return value.contains(".") || value.contains("://") ? .names([value]) : .refused
    }

    private static func listLine(_ line: Substring) -> Line {
        var fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
        if let lead = fields.first?.first, lead == "!" || lead == "[" { return .nothing }
        if let comment = fields.firstIndex(where: { $0.hasPrefix("#") }) { fields.removeSubrange(comment...) }
        guard let first = fields.first else { return .nothing }
        if fields.contains(where: { $0.contains("#") }) { return .refused }
        if fields.count == 1 { return .names([adblockDomain(first).map { "*." + $0 } ?? String(first)]) }
        guard hostsFileTargets.contains(String(first)) else { return .refused }
        let names = fields.dropFirst().filter { !hostsFileLocalNames.contains($0.lowercased()) }
        return names.isEmpty ? .nothing : .names(names.map(String.init))
    }

    private static func adblockDomain(_ field: Substring) -> String? {
        guard field.hasPrefix("||"), field.hasSuffix("^") else { return nil }
        let domain = field.dropFirst(2).dropLast()
        let isPlain = !domain.isEmpty && !domain.contains(where: { "/^$*|".contains($0) })
        return isPlain ? String(domain) : nil
    }

    private struct Collected {
        let limit: Int
        var entries: [BlocklistEntry] = []
        var values = Set<String>()
        var rejected = 0
        var duplicates = 0

        init(limit: Int) { self.limit = limit }

        mutating func take(_ names: [String]) -> Bool {
            var unreadable = false
            for name in names {
                guard let entry = BlocklistEntry(name), entry.kind != .url || entry.value.utf8.count <= BlocklistParser.maxURLBytes
                else { unreadable = true; continue }
                guard !values.contains(entry.value) else { duplicates += 1; continue }
                guard entries.count < limit else { return false }
                values.insert(entry.value)
                entries.append(entry)
            }
            if unreadable { rejected += 1 }
            return true
        }

        func result(isOverLimit: Bool) -> Result {
            Result(entries: BlocklistEntries(entries), rejectedLines: rejected, duplicates: duplicates, isOverLimit: isOverLimit)
        }
    }
}

extension BlocklistParser.Result {
    public func keepingReachable() throws(BlocklistDownload.Failure) -> Self {
        var result = self
        let kept = Array(entries.lazy.filter { !RuleGroupReach.isTooBroad($0) })
        guard !RuleGroupReach.coverTooMuch(RuleGroupReach.cidrRanges(of: kept)) else { throw .coversTooMuch }
        result.rejectedLines += entries.count - kept.count
        guard !kept.isEmpty || entries.isEmpty else { throw .empty(rejectedLines: result.rejectedLines) }
        result.entries = BlocklistEntries(kept)
        return result
    }
}

extension BlocklistEntries {
    public var withoutTooBroad: BlocklistEntries { BlocklistEntries(Array(lazy.filter { !RuleGroupReach.isTooBroad($0) })) }

    public var areReachable: Bool {
        !contains(where: RuleGroupReach.isTooBroad) && !RuleGroupReach.coverTooMuch(RuleGroupReach.cidrRanges(of: self))
    }
}
