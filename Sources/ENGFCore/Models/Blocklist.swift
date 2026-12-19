import ENGFRust
import Foundation

public enum BlocklistEntryKind: String, Sendable, Codable, Hashable, CaseIterable {
    case host, domain, ip, cidr, url
    public var title: String {
        switch self { case .host: "Host"; case .domain: "Domain + subdomains"; case .ip: "IP"; case .cidr: "CIDR"; case .url: "URL" }
    }
}

public struct BlocklistEntry: Sendable, Hashable, Codable {
    public let value: String
    public let kind: BlocklistEntryKind

    init(stored value: String, kind: BlocklistEntryKind) { (self.value, self.kind) = (value, kind) }

    public init?(_ raw: String) {
        var raw = raw
        let plain = raw.withUTF8 { engf_blocked_plain_kind($0.baseAddress, $0.count) }
        if let kind = UInt8(exactly: plain).flatMap(BlocklistEntryKind.init(code:)) {
            (value, self.kind) = (raw, kind)
        } else if let (value, kind) = Self.normalized(raw.trimmingCharacters(in: .whitespaces).lowercased()) {
            (self.value, self.kind) = (value, kind)
        } else {
            return nil
        }
    }

    private static let urlSchemes = ["http://", "https://", "hxxp://", "hxxps://"]

    private static func normalized(_ line: String) -> (String, BlocklistEntryKind)? {
        if line.isEmpty { return nil }
        if urlSchemes.contains(where: line.hasPrefix) {
            let url = line.hasPrefix("hxxp") ? line.replacingOccurrences(of: "hxxp", with: "http") : line
            guard let host = URL(string: url)?.host, !host.isEmpty, DomainName.isValid(DomainName.normalize(host)) else { return nil }
            return (url, .url)
        }
        if line.contains("/") { return CIDR(line).map { ($0.description, $0.isSingleAddress ? .ip : .cidr) } }
        if let address = IPAddress(line) { return (address.description, .ip) }
        if line.hasPrefix("*.") {
            let domain = String(line.dropFirst(2))
            return DomainName.isValid(domain) && domain.contains(".") ? ("*." + DomainName.normalize(domain), .domain) : nil
        }
        return DomainName.isValid(line) ? (DomainName.normalize(line), .host) : nil
    }

    public init(from decoder: Decoder) throws {
        let line = try decoder.singleValueContainer().decode(String.self)
        guard let entry = BlocklistEntry(line) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Invalid blocklist entry"))
        }
        self = entry
    }

    public func encode(to encoder: Encoder) throws {
        var line = encoder.singleValueContainer()
        try line.encode(value)
    }
}

public struct FeedAuth: Sendable, Hashable, Codable {
    public var username: String
    public var apiKey: String = ""
    public init(username: String = "", apiKey: String = "") {
        self.username = username; self.apiKey = apiKey
    }
    public var authorizationHeader: String {
        "Basic " + Data("\(username):\(apiKey)".utf8).base64EncodedString()
    }
    public var isEmpty: Bool { username.isEmpty && apiKey.isEmpty }

    private enum CodingKeys: String, CodingKey { case username, apiKey }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        apiKey = try c.decodeIfPresent(String.self, forKey: .apiKey) ?? ""
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(username, forKey: .username)
    }
}

public enum BlocklistSource: Sendable, Hashable, Codable {
    case imported(path: String)
    case builtIn(version: Int)
    case remote(url: URL)

    static let movedURLs: [String: URL] = [
        "https://feodotracker.abuse.ch/blocklist/?download=ipblocklist":
            URL(string: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt")!,
    ]

    static func current(_ url: URL) -> URL { movedURLs[url.absoluteString] ?? url }

    static func wasMoved(_ decoder: Decoder) -> Bool {
        guard let outer = try? decoder.container(keyedBy: SourceKey.self) else { return false }
        return [SourceKey.remote, .subscribed].contains { key in
            guard let payload = try? outer.nestedContainer(keyedBy: PayloadKey.self, forKey: key),
                  let raw = try? payload.decode(String.self, forKey: .url) else { return false }
            return movedURLs[raw] != nil
        }
    }

    private enum SourceKey: String, CodingKey { case imported, builtIn, remote, subscribed }
    private enum PayloadKey: String, CodingKey { case url, path, version }

    public init(from decoder: Decoder) throws {
        let outer = try decoder.container(keyedBy: SourceKey.self)
        guard let key = [SourceKey.imported, .remote, .builtIn, .subscribed].first(where: outer.contains) else {
            throw DecodingError.dataCorrupted(DecodingError.Context(
                codingPath: decoder.codingPath, debugDescription: "Expected one of imported/remote/builtIn/subscribed"))
        }
        let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: key)
        switch key {
        case .imported: self = .imported(path: try payload.decode(String.self, forKey: .path))
        case .builtIn: self = .builtIn(version: try payload.decode(Int.self, forKey: .version))
        case .remote: self = .remote(url: Self.current(try payload.decode(URL.self, forKey: .url)))
        case .subscribed:
            guard let url = URL(string: try payload.decode(String.self, forKey: .url)) else {
                throw DecodingError.dataCorrupted(DecodingError.Context(codingPath: decoder.codingPath, debugDescription: "Unreadable subscribed URL"))
            }
            self = .remote(url: Self.current(url))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var outer = encoder.container(keyedBy: SourceKey.self)
        switch self {
        case .imported(let path):
            var payload = outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .imported)
            try payload.encode(path, forKey: .path)
        case .builtIn(let version):
            var payload = outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .builtIn)
            try payload.encode(version, forKey: .version)
        case .remote(let url):
            var payload = outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .remote)
            try payload.encode(url, forKey: .url)
        }
    }
}

public enum BlocklistStatus: String, Sendable, Hashable, Codable, CaseIterable {
    case on, reportOnly, off
    public var title: String {
        switch self { case .on: "On"; case .reportOnly: "Report Only"; case .off: "Off" }
    }
}

public enum BlocklistDNSAnswer: String, Sendable, Hashable, Codable, CaseIterable {
    case nxdomain
    case noData
    case sinkhole
    case reportOnly

    public var title: String {
        switch self {
        case .nxdomain: "Does Not Exist (NXDOMAIN)"
        case .noData: "No Address (NOERROR, empty)"
        case .sinkhole: "Sinkhole Address"
        case .reportOnly: "Report Only"
        }
    }
}

public enum BlocklistScope: String, Sendable, Hashable, Codable, CaseIterable {
    case allApps, browsersOnly

    public var title: String {
        switch self { case .allApps: "Every app"; case .browsersOnly: "Browsers only" }
    }
}

public struct Blocklist: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var summary: String
    public var source: BlocklistSource
    public var isEnabled: Bool
    public var entries: BlocklistEntries
    public var blockedToday: Int
    public var updatedAt: Date
    public var sortOrder: Int
    public var checkedAt: Date?
    public var lastError: String?
    public var skippedLines: Int?
    public var subscriptionInterval: TimeInterval?
    public var chosenInterval: TimeInterval?
    public var scope: BlocklistScope = .allApps
    public var feedAuth: FeedAuth?
    public var feedCsvColumn: Int?
    public var machineID: String?
    public var etag: String?
    public var lastModified: String?
    public var reportsOnly: Bool = false
    public var dnsAnswer: BlocklistDNSAnswer?

    public init(id: UUID = UUID(), name: String, summary: String = "", source: BlocklistSource, isEnabled: Bool = true,
                entries: some Sequence<BlocklistEntry> = BlocklistEntries(), blockedToday: Int = 0, updatedAt: Date = Date(), sortOrder: Int = 0,
                checkedAt: Date? = nil, lastError: String? = nil, skippedLines: Int? = nil,
                subscriptionInterval: TimeInterval? = nil, scope: BlocklistScope = .allApps, feedAuth: FeedAuth? = nil,
                feedCsvColumn: Int? = nil, machineID: String? = nil) {
        (self.id, self.name, self.summary, self.source, self.isEnabled) = (id, name, summary, source, isEnabled)
        (self.entries, self.blockedToday, self.updatedAt, self.sortOrder) = (BlocklistEntries(entries), blockedToday, updatedAt, sortOrder)
        (self.checkedAt, self.lastError, self.skippedLines) = (checkedAt, lastError, skippedLines)
        (self.subscriptionInterval, self.scope, self.feedAuth) = (subscriptionInterval, scope, feedAuth)
        (self.feedCsvColumn, self.machineID) = (feedCsvColumn, machineID)
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, summary, source, isEnabled, entries, blockedToday, updatedAt, sortOrder
        case checkedAt, lastError, skippedLines, subscriptionInterval, scope, feedAuth, feedCsvColumn, machineID, chosenInterval, etag, lastModified, reportsOnly, dnsAnswer
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let source = try c.superDecoder(forKey: .source)
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name), source: try BlocklistSource(from: source))
        try c.fill(&summary, .summary)
        try c.fill(&isEnabled, .isEnabled)
        try c.fill(&entries, .entries)
        try c.fill(&blockedToday, .blockedToday)
        try c.fill(&updatedAt, .updatedAt)
        try c.fill(&sortOrder, .sortOrder)
        try c.fill(&checkedAt, .checkedAt)
        try c.fill(&lastError, .lastError)
        try c.fill(&skippedLines, .skippedLines)
        try c.fill(&subscriptionInterval, .subscriptionInterval)
        try c.fill(&scope, .scope)
        try c.fill(&feedAuth, .feedAuth)
        try c.fill(&feedCsvColumn, .feedCsvColumn)
        try c.fill(&machineID, .machineID)
        try c.fill(&chosenInterval, .chosenInterval)
        try c.fill(&reportsOnly, .reportsOnly)
        c.fillLeniently(&dnsAnswer, .dnsAnswer)
        guard !BlocklistSource.wasMoved(source) else { return }
        try c.fill(&etag, .etag)
        try c.fill(&lastModified, .lastModified)
    }

    public var entryCount: Int { entries.count }

    public var status: BlocklistStatus {
        get { isEnabled ? .on : (reportsOnly ? .reportOnly : .off) }
        set { isEnabled = newValue == .on; reportsOnly = newValue == .reportOnly }
    }
    public var isReportOnly: Bool { status == .reportOnly }

    private var origin: (short: String, full: String) {
        switch source {
        case .imported(let path): ("Imported file", path)
        case .builtIn: ("Built into eNGF", "eNGF")
        case .remote(let url): (url.host() ?? "Subscription", url.absoluteString)
        }
    }

    public var sourceDescription: String { origin.short }
    public var location: String { origin.full }
    public var isBuiltIn: Bool { if case .builtIn = source { true } else { false } }

    public var remoteURL: URL? {
        guard case .remote(let url) = source else { return nil }
        return url
    }

    public var hasAddressEntries: Bool {
        entries.prefix(1_000).contains { e in
            if e.kind == .ip || e.kind == .cidr { return true }
            return e.kind == .url && URL(string: e.value)?.host.map { IPAddress($0.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) != nil } == true
        }
    }

    public var containedKinds: String {
        let names: [BlocklistEntryKind: String] = [.host: "Domains", .domain: "Domains", .ip: "IPs", .cidr: "CIDR", .url: "URLs"]
        var listed: [String] = []
        for name in entries.kinds.compactMap({ names[$0] }) where !listed.contains(name) { listed.append(name) }
        return listed.isEmpty ? "Empty" : listed.joined(separator: ", ")
    }
}
