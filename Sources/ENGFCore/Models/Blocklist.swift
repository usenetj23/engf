import Foundation

public enum BlocklistEntryKind: String, Sendable, Codable, Hashable {
    case host, domain, ip, cidr, url
    public var title: String {
        switch self { case .host: "Host"; case .domain: "Domain + subdomains"; case .ip: "IP"; case .cidr: "CIDR"; case .url: "URL" }
    }
}

public struct BlocklistEntry: Sendable, Hashable, Codable {
    public let value: String
    public let kind: BlocklistEntryKind

    public init?(_ raw: String) {
        let v = raw.trimmingCharacters(in: .whitespaces).lowercased()
        guard !v.isEmpty else { return nil }
        if v.hasPrefix("http://") || v.hasPrefix("https://") || v.hasPrefix("hxxp://") || v.hasPrefix("hxxps://") {
            let cleaned = v.hasPrefix("hxxp") ? v.replacingOccurrences(of: "hxxp", with: "http") : v
            guard let u = URL(string: cleaned), let host = u.host, !host.isEmpty,
                  DomainName.isValid(DomainName.normalize(host)) else { return nil }
            self.value = cleaned; self.kind = .url
            return
        }
        if v.contains("/") {
            guard let c = CIDR(v) else { return nil }
            self.value = c.description; self.kind = c.isSingleAddress ? .ip : .cidr
        } else if let ip = IPAddress(v) {
            self.value = ip.description; self.kind = .ip
        } else if v.hasPrefix("*.") {
            let d = String(v.dropFirst(2))
            guard DomainName.isValid(d), d.contains(".") else { return nil }
            self.value = "*." + DomainName.normalize(d); self.kind = .domain
        } else {
            guard DomainName.isValid(v) else { return nil }
            self.value = DomainName.normalize(v); self.kind = .host
        }
    }

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let e = BlocklistEntry(s) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Invalid blocklist entry"))
        }
        self = e
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(value)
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
        if outer.contains(.imported) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .imported)
            self = .imported(path: try payload.decode(String.self, forKey: .path))
        } else if outer.contains(.remote) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .remote)
            self = .remote(url: Self.current(try payload.decode(URL.self, forKey: .url)))
        } else if outer.contains(.builtIn) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .builtIn)
            self = .builtIn(version: try payload.decode(Int.self, forKey: .version))
        } else if outer.contains(.subscribed) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .subscribed)
            let raw = try payload.decode(String.self, forKey: .url)
            guard let url = URL(string: raw) else {
                throw DecodingError.dataCorrupted(DecodingError.Context(
                    codingPath: decoder.codingPath, debugDescription: "Unreadable subscribed URL"))
            }
            self = .remote(url: Self.current(url))
        } else {
            throw DecodingError.dataCorrupted(DecodingError.Context(
                codingPath: decoder.codingPath,
                debugDescription: "Expected one of imported/remote/builtIn/subscribed"))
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
    public var entries: [BlocklistEntry]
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
                entries: [BlocklistEntry] = [], blockedToday: Int = 0, updatedAt: Date = Date(), sortOrder: Int = 0,
                checkedAt: Date? = nil, lastError: String? = nil, skippedLines: Int? = nil,
                subscriptionInterval: TimeInterval? = nil, scope: BlocklistScope = .allApps, feedAuth: FeedAuth? = nil,
                feedCsvColumn: Int? = nil, machineID: String? = nil) {
        self.machineID = machineID
        self.id = id; self.name = name; self.summary = summary; self.source = source; self.isEnabled = isEnabled
        self.entries = entries; self.blockedToday = blockedToday; self.updatedAt = updatedAt; self.sortOrder = sortOrder
        self.checkedAt = checkedAt; self.lastError = lastError; self.skippedLines = skippedLines
        self.subscriptionInterval = subscriptionInterval
        self.scope = scope
        self.feedAuth = feedAuth
        self.feedCsvColumn = feedCsvColumn
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, summary, source, isEnabled, entries, blockedToday, updatedAt, sortOrder
        case checkedAt, lastError, skippedLines, subscriptionInterval, scope, feedAuth, feedCsvColumn, machineID, chosenInterval, etag, lastModified, reportsOnly, dnsAnswer
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let source = try c.superDecoder(forKey: .source)
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name),
                  summary: try c.decodeIfPresent(String.self, forKey: .summary) ?? "",
                  source: try BlocklistSource(from: source),
                  isEnabled: try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true,
                  entries: try c.decodeIfPresent([BlocklistEntry].self, forKey: .entries) ?? [],
                  blockedToday: try c.decodeIfPresent(Int.self, forKey: .blockedToday) ?? 0,
                  updatedAt: try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date(),
                  sortOrder: try c.decodeIfPresent(Int.self, forKey: .sortOrder) ?? 0,
                  checkedAt: try c.decodeIfPresent(Date.self, forKey: .checkedAt),
                  lastError: try c.decodeIfPresent(String.self, forKey: .lastError),
                  skippedLines: try c.decodeIfPresent(Int.self, forKey: .skippedLines),
                  subscriptionInterval: try c.decodeIfPresent(TimeInterval.self, forKey: .subscriptionInterval),
                  scope: try c.decodeIfPresent(BlocklistScope.self, forKey: .scope) ?? .allApps,
                  feedAuth: try c.decodeIfPresent(FeedAuth.self, forKey: .feedAuth),
                  feedCsvColumn: try c.decodeIfPresent(Int.self, forKey: .feedCsvColumn),
                  machineID: try c.decodeIfPresent(String.self, forKey: .machineID))
        chosenInterval = try c.decodeIfPresent(TimeInterval.self, forKey: .chosenInterval)
        reportsOnly = try c.decodeIfPresent(Bool.self, forKey: .reportsOnly) ?? false
        dnsAnswer = (try? c.decodeIfPresent(BlocklistDNSAnswer.self, forKey: .dnsAnswer)) ?? nil
        guard !BlocklistSource.wasMoved(source) else { return }
        etag = try c.decodeIfPresent(String.self, forKey: .etag)
        lastModified = try c.decodeIfPresent(String.self, forKey: .lastModified)
    }

    public var entryCount: Int { entries.count }

    public var status: BlocklistStatus {
        get { isEnabled ? .on : (reportsOnly ? .reportOnly : .off) }
        set { isEnabled = newValue == .on; reportsOnly = newValue == .reportOnly }
    }
    public var isReportOnly: Bool { status == .reportOnly }

    public var sourceDescription: String {
        switch source {
        case .imported: "Imported file"
        case .builtIn: "Built into eNGF"
        case .remote(let url): url.host() ?? "Subscription"
        }
    }
    public var location: String {
        switch source {
        case .imported(let p): p
        case .builtIn: "eNGF"
        case .remote(let url): url.absoluteString
        }
    }
    public var isBuiltIn: Bool { if case .builtIn = source { true } else { false } }
    public var remoteURL: URL? { if case .remote(let url) = source { url } else { nil } }

    public var hasAddressEntries: Bool {
        entries.prefix(1_000).contains { e in
            if e.kind == .ip || e.kind == .cidr { return true }
            return e.kind == .url && URL(string: e.value)?.host.map { IPAddress($0.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) != nil } == true
        }
    }

    public var containedKinds: String {
        var seen: [String] = []
        for e in entries {
            let t: String
            switch e.kind { case .host, .domain: t = "Domains"; case .ip: t = "IPs"; case .cidr: t = "CIDR"; case .url: t = "URLs" }
            if !seen.contains(t) { seen.append(t) }
        }
        return seen.isEmpty ? "Empty" : seen.joined(separator: ", ")
    }
}

public final class BlocklistIndex: Sendable {
    struct Source: Sendable { var listID: UUID; var entry: String }
    private let hosts: [String: Source]
    private let domains: [String: Source]
    private let addresses: [IPAddress: Source]
    private let ranges: [(CIDR, Source)]
    private let nameFilter: BinaryFuseFilter?

    static let filterThreshold = 4_096

    var filterBytes: Int { nameFilter?.byteCount ?? 0 }

    var isEmpty: Bool { hosts.isEmpty && domains.isEmpty && addresses.isEmpty && ranges.isEmpty }

    public convenience init(lists: [Blocklist]) { self.init(lists: lists, filterThreshold: Self.filterThreshold) }

    init(lists: [Blocklist], filterThreshold: Int, filterAttempts: Int = BinaryFuseFilter.maximumAttempts) {
        var hosts: [String: Source] = [:]
        var domains: [String: Source] = [:]
        var addresses: [IPAddress: Source] = [:]
        var ranges: [(CIDR, Source)] = []
        for list in lists {
            for e in list.entries {
                let src = Source(listID: list.id, entry: e.value)
                switch e.kind {
                case .host: hosts[e.value] = hosts[e.value] ?? src
                case .domain:
                    let d = String(e.value.dropFirst(2))
                    domains[d] = domains[d] ?? src
                case .ip: if let ip = IPAddress(e.value) { addresses[ip] = addresses[ip] ?? src }
                case .cidr: if let c = CIDR(e.value) { ranges.append((c, src)) }
                case .url:
                    if let host = URL(string: e.value)?.host {
                        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
                        if let ip = IPAddress(bare) {
                            addresses[ip] = addresses[ip] ?? src
                        } else {
                            let h = DomainName.normalize(host)
                            hosts[h] = hosts[h] ?? src
                        }
                    }
                }
            }
        }
        self.hosts = hosts
        self.domains = domains
        self.addresses = addresses
        self.ranges = ranges
        if hosts.count + domains.count >= filterThreshold {
            let keys = hosts.keys.map { BinaryFuseFilter.key(.host, $0) } + domains.keys.map { BinaryFuseFilter.key(.domain, $0) }
            nameFilter = BinaryFuseFilter(keys: keys, attemptLimit: filterAttempts)
        } else {
            nameFilter = nil
        }
    }

    public struct Hit: Sendable, Hashable {
        public var listID: UUID
        public var entry: String
        public var specificity: Specificity
    }

    public func match(host: String?, ip: String?, where accepts: (Hit) -> Bool = { _ in true }, rank: ((Hit) -> Int)? = nil) -> Hit? {
        var best: Hit?
        func consider(_ s: Source, _ spec: Specificity) {
            let hit = Hit(listID: s.listID, entry: s.entry, specificity: spec)
            guard accepts(hit) else { return }
            if let current = best {
                if let rank {
                    if rank(hit) >= rank(current) { return }
                } else if !(spec > current.specificity) {
                    return
                }
            }
            best = hit
        }
        func spec(rank: Int, detail: Int) -> Specificity {
            Specificity(serverRank: rank, serverDetail: detail, portRank: 0, appRank: 0, extras: 0)
        }
        if let host {
            let h = DomainName.normalize(host)
            if let nameFilter, let probes = Self.filteredProbes(h, nameFilter) {
                if probes.host, let s = hosts[h] { consider(s, spec(rank: 4, detail: 0)) }
                for (candidate, labelCount) in probes.suffixes {
                    if let s = domains[candidate] { consider(s, spec(rank: 3, detail: labelCount)) }
                }
            } else {
                if let s = hosts[h] { consider(s, spec(rank: 4, detail: 0)) }
                var labels = h.split(separator: ".").map(String.init)
                while labels.count >= 2 {
                    let candidate = labels.joined(separator: ".")
                    if let s = domains[candidate] { consider(s, spec(rank: 3, detail: labels.count)) }
                    labels.removeFirst()
                }
            }
        }
        if let ip, let addr = IPAddress(ip), !(host != nil && SharedInfrastructure.isSharedAddress(addr)) {
            if let s = addresses[addr] { consider(s, spec(rank: 4, detail: 0)) }
            for (cidr, s) in ranges where cidr.contains(addr) { consider(s, spec(rank: 2, detail: cidr.prefixLength)) }
        }
        return best
    }

    private static func filteredProbes(_ name: String, _ filter: BinaryFuseFilter) -> (host: Bool, suffixes: [(String, Int)])? {
        var name = name
        return name.withUTF8 { bytes -> (host: Bool, suffixes: [(String, Int)])? in
            guard !bytes.isEmpty else { return (false, []) }
            let dot = UInt8(ascii: ".")
            var starts = [0]
            var previous = -1
            for (i, b) in bytes.enumerated() where b == dot {
                if i == 0 || i == previous + 1 { return nil }
                starts.append(i + 1); previous = i
            }
            if bytes.count == previous + 1 { return nil }
            let host = filter.mayContain(BinaryFuseFilter.key(.host, bytes[...]))
            var suffixes: [(String, Int)] = []
            for (k, start) in starts.enumerated() where starts.count - k >= 2 {
                let slice = bytes[start...]
                if filter.mayContain(BinaryFuseFilter.key(.domain, slice)) {
                    suffixes.append((String(decoding: slice, as: UTF8.self), starts.count - k))
                }
            }
            return (host, suffixes)
        }
    }
}
