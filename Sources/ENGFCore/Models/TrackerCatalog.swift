import Foundation

public enum TrackerCategory: String, Sendable, Codable, Hashable {
    case advertising, analytics, crashReporting, location, messaging

    public var title: String {
        switch self {
        case .advertising: tr("Advertising")
        case .analytics: tr("Analytics")
        case .crashReporting: tr("Crash reporting")
        case .location: tr("Location")
        case .messaging: tr("Messaging##trackers")
        }
    }
}

public struct TrackerCatalog: Sendable {
    public struct Tracker: Sendable, Hashable, Identifiable {
        public let name: String
        public let company: String
        public let category: TrackerCategory
        public let domains: [String]
        public let offListDomains: [String]
        public let isNeeded: Bool

        public var id: String { company + "|" + name }

        public init(name: String, company: String, category: TrackerCategory, domains: [String], offListDomains: [String] = [],
                    isNeeded: Bool = false) {
            self.name = name
            self.company = company
            self.category = category
            self.domains = domains.map(DomainName.normalize)
            self.offListDomains = offListDomains.map(DomainName.normalize)
            self.isNeeded = isNeeded
        }

        public func isListed(_ domain: String) -> Bool { !isNeeded && domains.contains(domain) }
    }

    public struct Match: Sendable, Hashable {
        public var tracker: Tracker
        public var domain: String
        public var isListed: Bool { tracker.isListed(domain) }
        public var name: String { tr("\(tracker.name) by \(tracker.company)") }
    }

    public static let listID = UUID(uuidString: "7AC4E125-0000-4000-8000-00000000B10C")!
    public static let listName = stored("Known Trackers")
    public static let listSummary = stored("Analytics, advertising, crash reporting and location trackers known to the Exodus Privacy database, built into eNGF and updated with it. Sign-in, update, payment and AI services are never on it, and trackers apps need to work for you (such as push notifications) are left out.")

    public static let empty = TrackerCatalog(version: 0, trackers: [])

    public let version: Int
    public let trackers: [Tracker]
    private let owners: [String: Int]

    public init(version: Int, trackers: [Tracker]) {
        var owners: [String: Int] = [:]
        for (position, tracker) in trackers.enumerated() {
            for domain in tracker.domains + tracker.offListDomains { owners[domain] = owners[domain] ?? position }
        }
        self.version = version
        self.trackers = trackers
        self.owners = owners
    }

    public init(data: Data) throws {
        let file = try JSONDecoder().decode(CatalogFile.self, from: data)
        self.init(version: file.version, trackers: file.companies.flatMap(\.trackers))
    }

    public init(url: URL) throws { try self.init(data: Data(contentsOf: url)) }

    public var isEmpty: Bool { trackers.isEmpty }

    public func match(host: String?) -> Match? {
        guard let host, !host.isEmpty, IPAddress(host) == nil else { return nil }
        let labels = DomainName.normalize(host).split(separator: ".")
        for start in labels.indices.dropLast() {
            let domain = labels[start...].joined(separator: ".")
            if let owner = owners[domain] { return Match(tracker: trackers[owner], domain: domain) }
        }
        return nil
    }

    public var blocklistEntries: [BlocklistEntry] {
        var listed = Set<String>()
        var entries: [BlocklistEntry] = []
        for tracker in trackers where !tracker.isNeeded {
            for domain in tracker.domains where listed.insert(domain).inserted {
                if let entry = BlocklistEntry("*." + domain) { entries.append(entry) }
            }
        }
        return entries
    }

    public func makeList(enabled: Bool, updatedAt: Date, sortOrder: Int) -> Blocklist {
        Blocklist(id: Self.listID, name: Self.listName, summary: Self.listSummary, source: .builtIn(version: version),
                  isEnabled: enabled, entries: blocklistEntries, updatedAt: updatedAt, sortOrder: sortOrder)
    }
}

private struct CatalogFile: Decodable {
    struct Company: Decodable {
        let trackers: [TrackerCatalog.Tracker]

        private enum CodingKeys: String, CodingKey { case name, trackers }
        private enum EntryKeys: String, CodingKey { case name, category, domains, offListDomains, needed }

        init(from decoder: Decoder) throws {
            let company = try decoder.container(keyedBy: CodingKeys.self)
            let owner = try company.decode(String.self, forKey: .name)
            var list = try company.nestedUnkeyedContainer(forKey: .trackers)
            var read: [TrackerCatalog.Tracker] = []
            while !list.isAtEnd {
                let entry = try list.nestedContainer(keyedBy: EntryKeys.self)
                read.append(TrackerCatalog.Tracker(
                    name: try entry.decode(String.self, forKey: .name), company: owner,
                    category: try entry.decode(TrackerCategory.self, forKey: .category),
                    domains: try entry.decodeIfPresent([String].self, forKey: .domains) ?? [],
                    offListDomains: try entry.decodeIfPresent([String].self, forKey: .offListDomains) ?? [],
                    isNeeded: try entry.decodeIfPresent(Bool.self, forKey: .needed) ?? false))
            }
            trackers = read
        }
    }

    let version: Int
    let companies: [Company]
}
