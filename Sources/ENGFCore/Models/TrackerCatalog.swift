import Foundation

public enum TrackerCategory: String, Sendable, Codable, Hashable {
    case analytics, advertising, crashReporting, location, messaging

    public var title: String {
        switch self {
        case .analytics: "Analytics"
        case .advertising: "Advertising"
        case .crashReporting: "Crash reporting"
        case .location: "Location"
        case .messaging: "Messaging"
        }
    }
}

public struct TrackerCatalog: Sendable {
    public struct Tracker: Sendable, Hashable, Identifiable {
        public var name: String
        public var company: String
        public var category: TrackerCategory
        public var domains: [String]
        public var offListDomains: [String]
        public var isNeeded: Bool

        public var id: String { "\(company)|\(name)" }

        public init(name: String, company: String, category: TrackerCategory, domains: [String], offListDomains: [String] = [],
                    isNeeded: Bool = false) {
            self.name = name; self.company = company; self.category = category
            self.domains = domains.map(DomainName.normalize); self.offListDomains = offListDomains.map(DomainName.normalize)
            self.isNeeded = isNeeded
        }

        public func isListed(_ domain: String) -> Bool { !isNeeded && domains.contains(domain) }
    }

    public struct Match: Sendable, Hashable {
        public var tracker: Tracker
        public var domain: String
    }

    public static let listID = UUID(uuidString: "7AC4E125-0000-4000-8000-00000000B10C")!
    public static let listName = "Known Trackers"
    public static let listSummary = "Analytics, advertising, crash reporting and location trackers known to the Exodus Privacy database, built into eNGF and updated with it. Sign-in, update, payment and AI services are never on it, and trackers apps need to work for you (such as push notifications) are left out."

    public let version: Int
    public let trackers: [Tracker]
    private let byDomain: [String: Int]

    public static let empty = TrackerCatalog(version: 0, trackers: [])

    public init(version: Int, trackers: [Tracker]) {
        self.version = version
        self.trackers = trackers
        var index: [String: Int] = [:]
        for (i, t) in trackers.enumerated() { for d in t.domains + t.offListDomains where index[d] == nil { index[d] = i } }
        byDomain = index
    }

    public init(data: Data) throws {
        let file = try JSONDecoder().decode(File.self, from: data)
        self.init(version: file.version, trackers: file.companies.flatMap { company in
            company.trackers.map { Tracker(name: $0.name, company: company.name, category: $0.category, domains: $0.domains ?? [],
                                           offListDomains: $0.offListDomains ?? [], isNeeded: $0.needed ?? false) }
        })
    }

    public init(url: URL) throws { try self.init(data: Data(contentsOf: url)) }

    public var isEmpty: Bool { trackers.isEmpty }

    public func match(host: String?) -> Match? {
        guard let host, !host.isEmpty, IPAddress(host) == nil else { return nil }
        var labels = DomainName.normalize(host).split(separator: ".")
        while labels.count >= 2 {
            let candidate = labels.joined(separator: ".")
            if let i = byDomain[candidate] { return Match(tracker: trackers[i], domain: candidate) }
            labels.removeFirst()
        }
        return nil
    }

    public var blocklistEntries: [BlocklistEntry] {
        var seen = Set<String>()
        return trackers.filter { !$0.isNeeded }.flatMap(\.domains).compactMap { d in
            seen.insert(d).inserted ? BlocklistEntry("*." + d) : nil
        }
    }

    public func makeList(enabled: Bool, updatedAt: Date, sortOrder: Int) -> Blocklist {
        Blocklist(id: Self.listID, name: Self.listName, summary: Self.listSummary, source: .builtIn(version: version),
                  isEnabled: enabled, entries: blocklistEntries, updatedAt: updatedAt, sortOrder: sortOrder)
    }


    private struct File: Decodable {
        struct Company: Decodable { var name: String; var trackers: [Entry] }
        struct Entry: Decodable {
            var name: String; var category: TrackerCategory; var domains: [String]?; var offListDomains: [String]?; var needed: Bool?
        }
        var version: Int
        var companies: [Company]
    }
}
