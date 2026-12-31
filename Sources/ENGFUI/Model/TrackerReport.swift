import Foundation
import ENGFCore

nonisolated public enum TrackerReportRange: String, CaseIterable, Identifiable, Hashable, Sendable {
    case h1, h24, d7, d30, all

    public var id: Self { self }

    private var hours: Double? {
        [.h1: 1, .h24: 24, .d7: 7 * 24, .d30: 30 * 24][self]
    }

    public var duration: TimeInterval? { hours.map { $0 * 3600 } }

    public var title: String {
        switch self {
        case .h1: tr("Last hour")
        case .h24: tr("Last 24 hours")
        case .d7: tr("Last 7 days")
        case .d30: tr("Last 30 days")
        case .all: tr("All history")
        }
    }

    var phrase: String {
        switch self {
        case .h1: tr("last hour")
        case .h24: tr("last 24 hours")
        case .d7: tr("last 7 days")
        case .d30: tr("last 30 days")
        case .all: tr("all history")
        }
    }

    func start(before now: Date) -> Date { duration.map { now - $0 } ?? .distantPast }
}

nonisolated public struct TrackerContact: Identifiable, Hashable, Sendable {
    public var host: String
    public var tracker: TrackerCatalog.Tracker
    public var domain: String
    public var allowed: Int
    public var blocked: Int
    public var lastSeen: Date

    public var id: String { host }
    public var connections: Int { blocked + allowed }

    static func busier(_ lhs: Self, than rhs: Self) -> Bool {
        (lhs.connections, rhs.host) > (rhs.connections, lhs.host)
    }
}

nonisolated private protocol TrackerTally {
    var tallied: [TrackerContact] { get }
}

nonisolated extension TrackerTally {
    var sumAllowed: Int { tallied.reduce(into: 0) { $0 += $1.allowed } }
    var sumBlocked: Int { tallied.reduce(into: 0) { $0 += $1.blocked } }
    var newest: Date { tallied.lazy.map(\.lastSeen).max() ?? .distantPast }
}

nonisolated private func uniqueSorted(_ names: some Sequence<String>) -> [String] {
    Set(names).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
}

nonisolated public struct AppTrackers: Identifiable, Hashable, Sendable, TrackerTally {
    public var app: AppIdentity
    public var contacts: [TrackerContact]

    var tallied: [TrackerContact] { contacts }
    public var id: String { app.id }
    public var trackerCount: Int { Set(contacts.lazy.map(\.tracker.id)).count }
    public var companies: [String] { uniqueSorted(contacts.lazy.map(\.tracker.company)) }
    public var allowed: Int { sumAllowed }
    public var blocked: Int { sumBlocked }
    public var connections: Int { allowed + blocked }
    public var lastSeen: Date { newest }
}

nonisolated public struct CompanyTrackers: Identifiable, Hashable, Sendable, TrackerTally {
    public struct Contact: Identifiable, Hashable, Sendable {
        public var app: AppIdentity
        public var contact: TrackerContact
        public var id: String { app.id + "|" + contact.host }
    }

    public var company: String
    public var contacts: [Contact]

    var tallied: [TrackerContact] { contacts.map(\.contact) }
    public var id: String { company }
    public var trackers: [String] { uniqueSorted(contacts.lazy.map(\.contact.tracker.name)) }
    public var appCount: Int { Set(contacts.lazy.map(\.app.id)).count }
    public var allowed: Int { sumAllowed }
    public var blocked: Int { sumBlocked }
    public var connections: Int { allowed + blocked }
    public var lastSeen: Date { newest }
}

nonisolated public struct TrackerReport: Hashable, Sendable {
    public var apps: [AppTrackers] = []
    public var companies: [CompanyTrackers] = []

    public var isEmpty: Bool { apps.isEmpty }

    public init() {}

    init(totals: [ConnectionTotals.Total], catalog: TrackerCatalog) {
        var order: [String] = []
        var seen: [String: (app: AppIdentity, hosts: [String: TrackerContact])] = [:]
        for total in totals {
            guard let host = total.host, let match = catalog.match(host: host) else { continue }
            let name = DomainName.normalize(host)
            if seen[total.app.id] == nil { order.append(total.app.id); seen[total.app.id] = (total.app, [:]) }
            let start = TrackerContact(host: name, tracker: match.tracker, domain: match.domain, allowed: 0, blocked: 0, lastSeen: total.lastSeen)
            var contact = seen[total.app.id]?.hosts[name] ?? start
            contact.blocked += total.denied
            contact.allowed += total.connections - total.denied
            contact.lastSeen = max(contact.lastSeen, total.lastSeen)
            seen[total.app.id]?.hosts[name] = contact
        }
        apps = order.compactMap { seen[$0] }
            .map { AppTrackers(app: $0.app, contacts: $0.hosts.values.sorted(by: TrackerContact.busier)) }
            .sorted { ($0.connections, $1.app.name) > ($1.connections, $0.app.name) }
        companies = Self.companies(of: apps)
    }

    private static func companies(of apps: [AppTrackers]) -> [CompanyTrackers] {
        let pairs = apps.flatMap { app in app.contacts.map { CompanyTrackers.Contact(app: app.app, contact: $0) } }
        let ranked = pairs.enumerated().sorted { a, b in
            if TrackerContact.busier(a.element.contact, than: b.element.contact) { return true }
            if TrackerContact.busier(b.element.contact, than: a.element.contact) { return false }
            return a.offset < b.offset
        }.map(\.element)
        return Dictionary(grouping: ranked, by: \.contact.tracker.company)
            .map { CompanyTrackers(company: $0.key, contacts: $0.value) }
            .sorted { ($0.connections, $1.company) > ($1.connections, $0.company) }
    }

    func apps(matching text: String) -> [AppTrackers] {
        let word = text.trimmingCharacters(in: .whitespaces)
        if word.isEmpty { return apps }
        return apps.filter { entry in
            entry.app.name.localizedCaseInsensitiveContains(word) || entry.contacts.contains { $0.mentions(word) }
        }
    }

    func companies(matching text: String) -> [CompanyTrackers] {
        let word = text.trimmingCharacters(in: .whitespaces)
        if word.isEmpty { return companies }
        return companies.filter { entry in
            entry.company.localizedCaseInsensitiveContains(word)
                || entry.contacts.contains { $0.app.name.localizedCaseInsensitiveContains(word) || $0.contact.mentions(word, company: false) }
        }
    }

    func summary(over range: TrackerReportRange) -> String {
        if isEmpty { return range.title }
        let trackers = Set(apps.flatMap { $0.contacts.map(\.tracker.id) }).count
        return tr("\(apps.count) apps, \(trackers) trackers from \(companies.count) companies, \(range.phrase)")
    }
}

nonisolated private extension TrackerContact {
    func mentions(_ word: String, company: Bool = true) -> Bool {
        [host, tracker.name].contains { $0.localizedCaseInsensitiveContains(word) }
            || (company && tracker.company.localizedCaseInsensitiveContains(word))
    }
}

nonisolated public struct TrackerBlocking: Hashable, Sendable {
    public var blockable: Int
    public var blocked: Int
    public var needed: [String]

    public var isOn: Bool { blockable != 0 && blockable == blocked }
}

struct TrackerReportCache {
    var version = -1
    var reports: [TrackerReportRange: TrackerReport] = [:]
}
