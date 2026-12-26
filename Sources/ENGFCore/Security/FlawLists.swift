import ENGFRust
import Foundation

public enum FlawFeed: UInt8, Sendable, CaseIterable, Codable {
    case bitnami, curl, openSSL, exploited, pythonSupport, nodeSupport, openSSLSupport

    public var url: URL {
        switch self {
        case .bitnami: URL(string: "https://codeload.github.com/bitnami/vulndb/tar.gz/refs/heads/main")!
        case .curl: URL(string: "https://curl.se/docs/vuln.json")!
        case .openSSL: URL(string: "https://codeload.github.com/openssl/release-metadata/tar.gz/refs/heads/main")!
        case .exploited: URL(string: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")!
        case .pythonSupport: URL(string: "https://endoflife.date/api/v1/products/python/")!
        case .nodeSupport: URL(string: "https://endoflife.date/api/v1/products/nodejs/")!
        case .openSSLSupport: URL(string: "https://endoflife.date/api/v1/products/openssl/")!
        }
    }

    var isArchive: Bool { self == .bitnami || self == .openSSL }

    static let maximumDownload = 32 << 20
    static let maximumUnpacked: UInt64 = 128 << 20

    public enum Failure: Error, Equatable, LocalizedError {
        case unreadable
        public var errorDescription: String? { "The list could not be read." }
    }

    @concurrent public static func fetch(_ feed: FlawFeed, _ validators: BlocklistDownload.Validators?) async throws -> (Data, BlocklistDownload.Validators) {
        let (body, received) = try await BlocklistDownload.download(feed.url, validators: validators, limit: maximumDownload)
        guard let kept = try feed.kept(of: body) else { throw Failure.unreadable }
        return (kept, received)
    }

    func kept(of body: Data) throws -> Data? {
        let list = isArchive ? try Self.unpacked(body) : body
        let kept = list.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled(room: 1 << 20) { engf_flaws_feed(rawValue, bytes.baseAddress, bytes.count, $0, $1) }
        }
        return kept.isEmpty ? nil : Data(kept)
    }

    private static func unpacked(_ body: Data) throws -> Data {
        let folder = FileManager.default.temporaryDirectory.appending(path: "engf-flaws-\(UUID().uuidString)", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }
        let packed = folder.appending(path: "list.gz"), plain = folder.appending(path: "list")
        try body.write(to: packed)
        try Gunzip.decompress(packed, to: plain, limit: maximumUnpacked)
        return try Data(contentsOf: plain)
    }
}

public struct FlawLists: Sendable, Codable, Equatable {
    public struct Item: Sendable, Codable, Equatable {
        public var kept: Data?
        public var validators = BlocklistDownload.Validators()
        public var updatedAt: Date?
        public var checkedAt: Date
        public var lastError: String?
    }

    public private(set) var items: [UInt8: Item] = [:]

    public init() {}

    public subscript(feed: FlawFeed) -> Item? { items[feed.rawValue] }

    static let refreshInterval: TimeInterval = 86_400

    public func isDue(_ feed: FlawFeed, now: Date) -> Bool {
        guard let item = self[feed] else { return true }
        let interval = item.lastError == nil ? Self.refreshInterval : BlocklistDownload.retryInterval
        return item.checkedAt > now || now.timeIntervalSince(item.checkedAt) >= interval
    }

    public mutating func record(_ feed: FlawFeed, _ result: Result<(Data, BlocklistDownload.Validators), Error>, at now: Date) {
        var item = self[feed] ?? Item(checkedAt: now)
        item.checkedAt = now
        item.lastError = nil
        switch result {
        case .success((let kept, let validators)): (item.kept, item.validators, item.updatedAt) = (kept, validators, now)
        case .failure(BlocklistDownload.Failure.notModified): item.updatedAt = now
        case .failure(let error): item.lastError = error.localizedDescription
        }
        items[feed.rawValue] = item
    }

    public var isEmpty: Bool { items.values.allSatisfy { $0.kept == nil } }
    public var updatedAt: Date? { items.values.filter { $0.kept != nil }.compactMap(\.updatedAt).min() }
    public var failures: [String] { FlawFeed.allCases.compactMap { feed in self[feed]?.lastError.map { "\(feed.url.host() ?? ""): \($0)" } } }

    public func report(on program: ProgramVersion, day: Date) -> FlawReport? {
        guard !isEmpty, let version = program.version else { return nil }
        var sections = RuleWire()
        let kept = items.sorted { $0.key < $1.key }.compactMap(\.value.kept)
        sections.count(kept.count)
        kept.forEach { sections.raw($0) }
        let text = Array(version.utf8), today = Array(day.formatted(.iso8601.year().month().day()).utf8)
        return FlawReport(sections.read { bytes, count in
            WireReader.filled { engf_flaws_assess(bytes, count, program.product.rawValue, text, text.count, today, today.count, $0, $1) }
        })
    }
}

public struct FlawReport: Sendable, Hashable {
    public enum Severity: UInt8, Sendable, Comparable, Codable {
        case unknown, low, medium, high, critical
        public static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
        public var title: String {
            switch self {
            case .unknown: "Not rated"
            case .low: "Low"
            case .medium: "Medium"
            case .high: "High"
            case .critical: "Critical"
            }
        }
    }

    public struct Branch: Sendable, Hashable {
        public var name: String
        public var latest: String
        public var releasedOn: String?
        public var endsOn: String?
        public var hasEnded: Bool
    }

    public struct Flaw: Sendable, Hashable, Identifiable, Codable {
        public var id: String
        public var summary: String
        public var severity: Severity
        public var isExploited: Bool
        public var mayApply: Bool
        public var fixedIn: String?
        public var page: URL? { URL(string: id.hasPrefix("CVE-") ? "https://www.cve.org/CVERecord?id=\(id)" : "https://osv.dev/vulnerability/\(id)") }

        public init(id: String, summary: String, severity: Severity, isExploited: Bool = false, mayApply: Bool = false, fixedIn: String? = nil) {
            (self.id, self.summary, self.severity, self.isExploited, self.mayApply, self.fixedIn) = (id, summary, severity, isExploited, mayApply, fixedIn)
        }

        init?(_ reader: inout WireReader) {
            guard let severity = reader.number(UInt8.self).flatMap(Severity.init), let isExploited = reader.flag(), let mayApply = reader.flag(),
                  let id = reader.text(), let summary = reader.text(), let fixed = reader.optionalText() else { return nil }
            self.init(id: id, summary: summary, severity: severity, isExploited: isExploited, mayApply: mayApply, fixedIn: fixed)
        }
    }

    public var hasList: Bool
    public var isBehind: Bool
    public var branch: Branch?
    public var flaws: [Flaw]

    public init(hasList: Bool, isBehind: Bool = false, branch: Branch? = nil, flaws: [Flaw] = []) {
        (self.hasList, self.isBehind, self.branch, self.flaws) = (hasList, isBehind, branch, flaws)
    }

    init?(_ bytes: [UInt8]) {
        var reader = WireReader(bytes)
        guard let hasList = reader.flag(), let isBehind = reader.flag(), let hasBranch = reader.flag() else { return nil }
        self.init(hasList: hasList, isBehind: isBehind)
        if hasBranch {
            guard let hasEnded = reader.flag(), let name = reader.text(), let latest = reader.text(),
                  let released = reader.optionalText(), let ends = reader.optionalText() else { return nil }
            branch = Branch(name: name, latest: latest, releasedOn: released, endsOn: ends, hasEnded: hasEnded)
        }
        guard let flaws = reader.list(Flaw.init) else { return nil }
        self.flaws = flaws
    }

    static func sorted(_ flaws: [Flaw]) -> [Flaw] {
        func rank(_ flaw: Flaw) -> (Int, Int, UInt8) { (flaw.isExploited ? 1 : 0, flaw.mayApply ? 0 : 1, flaw.severity.rawValue) }
        return flaws.sorted { a, b in
            rank(a) == rank(b) ? a.id.compare(b.id, options: .numeric) == .orderedDescending : rank(a) > rank(b)
        }
    }

    public var exploited: [Flaw] { flaws.filter { $0.isExploited && !$0.mayApply } }
    public var isWarning: Bool { !flaws.isEmpty || branch?.hasEnded == true }

    public var headline: String? {
        var parts: [String] = []
        let sure = flaws.count { !$0.mayApply }, open = flaws.count - sure
        let exploited = exploited.count
        if exploited > 0 { parts.append("\(exploited) \(exploited == 1 ? "flaw" : "flaws") used in attacks") }
        if sure > 0 { parts.append("\(sure) known \(sure == 1 ? "flaw" : "flaws")") }
        if open > 0 { parts.append("\(open) that may apply") }
        if let branch, branch.hasEnded { parts.append("support for \(branch.name) has ended") }
        if isBehind, let branch { parts.append("\(branch.latest) is available") }
        guard var text = parts.isEmpty ? nil : parts.joined(separator: ", ") else { return nil }
        text.replaceSubrange(...text.startIndex, with: text.prefix(1).uppercased())
        return text
    }
}
