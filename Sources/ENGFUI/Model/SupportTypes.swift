import Foundation
import ENGFCore

public struct MatchedRuleInfo: Hashable, Sendable {
    public var title: String
    public var meta: String
    public var ruleID: UUID?
    public var blocklistID: UUID?
    public var action: RuleAction
}

public struct ApplicationSummary: Identifiable, Hashable, Sendable {
    public var id: String { app.id }
    public var app: AppIdentity
    public var ruleCount: Int
    public var flowCount: Int
    public var totalConnections: Int
    public var allowedCount: Int
    public var deniedCount: Int
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public var lastSeen: Date?
    public var isLive: Bool
    public var verdict: RuleBadge.Kind
}

public struct MapPin: Identifiable, Hashable, Sendable {
    public var id: String
    public var city: String
    public var region: String? = nil
    public var country: String
    public var countryCode: String
    public var latitude: Double
    public var longitude: Double
    public var connections: Int
    public var denied: Int
    public var allDenied: Bool { denied >= connections && connections > 0 }
    public var hasCity: Bool { !city.isEmpty }
    public var countryTitle: String { GeoLocation(country: country, countryCode: countryCode, latitude: 0, longitude: 0).countryTitle }
    public var placeName: String {
        switch (city.isEmpty, region) {
        case (true, _): countryTitle
        case (false, let region?) where region != city: "\(city), \(region)"
        case (false, _): city
        }
    }
}

public enum BlocklistCheck: Hashable, Sendable {
    case empty
    case blocked(listName: String, entry: String)
    case onDisabledList(listName: String)
    case clear
}

public struct ModelError: Identifiable, Hashable, Sendable, LocalizedError {
    public var id = UUID()
    public var title: String
    public var message: String
    public var errorDescription: String? { message }
}

public struct RulesImportSummary: Hashable, Sendable {
    public var addedRules: Int
    public var skippedRules: Int
    public var addedGroups: Int
    public var evaluationNote: String? = nil
}

public enum RulesImportMode: Sendable { case merge, replace }

public struct RuleEditorRequest: Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var rule: Rule
    public var isNew: Bool
    public var context: String?
    public var alert: PendingAlert?
    public var title: String { isNew ? tr("New Rule") : tr("Edit Rule") }
}

public enum MonitorDecision: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
    case all, allowed, denied, undecided
    public var id: String { rawValue }
    public var title: String { switch self { case .all: tr("All Rules"); case .allowed: tr("Allowed"); case .denied: tr("Denied"); case .undecided: tr("Undecided") } }
}

public struct MonitorFilter: Hashable, Sendable, Codable {
    public enum Direction: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case all, outgoing, incoming
        public var id: String { rawValue }
        public var title: String { traffic.map { $0 == .outgoing ? tr("Outgoing") : tr("Incoming") } ?? tr("Both Directions") }
        var traffic: TrafficDirection? {
            switch self {
            case .all: nil
            case .outgoing: .outgoing
            case .incoming: .incoming
            }
        }
    }

    public enum State: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case all, listen, established, datagram, closed, blocked
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .all: tr("Any State")
            case .listen: tr("Listen")
            case .established: tr("Established")
            case .datagram: tr("Datagram")
            case .closed: tr("Closed")
            case .blocked: tr("Blocked")
            }
        }
    }

    public enum Scope: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case all, localNetwork, internet
        public var id: String { rawValue }
        public var title: String { switch self { case .all: tr("Any Network"); case .localNetwork: tr("Local Network"); case .internet: tr("Internet") } }
    }

    public enum RunBy: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case anyone, me, system, otherUsers
        public var id: String { rawValue }
        public var title: String {
            switch self { case .anyone: tr("Anyone"); case .me: tr("Me"); case .system: tr("System"); case .otherUsers: tr("Other Users") }
        }
        func accepts(_ userID: UInt32?) -> Bool {
            guard self != .anyone else { return true }
            guard let userID else { return false }
            switch self {
            case .anyone: return true
            case .me: return userID == getuid()
            case .system: return ProcessOwner.system.matches(userID)
            case .otherUsers: return !ProcessOwner.system.matches(userID) && userID != getuid()
            }
        }
    }

    public var decision: MonitorDecision = .all
    public var state: State = .all
    public var scope: Scope = .all
    public var hidesNetworkExtensions = false
    public var runBy: RunBy = .anyone
    public var liveOnly = false
    public var direction: Direction = .all
    public var transports: Set<TransportProtocol> = []
    public var conditions: [MonitorCondition] = []

    public init() {}

    public var isActive: Bool {
        var plain = self
        plain.conditions = conditions.filter { !$0.isEmpty }
        return plain != MonitorFilter()
    }

    var showsListeningOnly: Bool {
        state == .listen && decision == .all && !liveOnly && direction != .outgoing
            && scope == .all && !hidesNetworkExtensions && runBy == .anyone
            && (transports.isEmpty || transports.contains(.tcp)) && conditions.allSatisfy(\.isEmpty)
    }

    public func accepts(_ c: Connection) -> Bool { test(c) }

    var test: (Connection) -> Bool {
        let tests = conditions.compactMap(\.test)
        return { c in passes(c) && tests.allSatisfy { $0(c) } }
    }

    private func passes(_ c: Connection) -> Bool {
        if decision == .allowed, c.isDenied { return false }
        if decision == .denied, !c.isDenied { return false }
        if state != .all && c.state.rawValue != state.rawValue { return false }
        if liveOnly, !c.isLive { return false }
        switch scope {
        case .all: break
        case .localNetwork: if !c.endpoint.isOnLocalNetwork { return false }
        case .internet: if c.endpoint.isOnLocalNetwork { return false }
        }
        if hidesNetworkExtensions, c.app.path.contains(".systemextension/") || c.app.path.contains(".appex/") { return false }
        if !runBy.accepts(c.app.userID) { return false }
        if let only = direction.traffic, c.direction != only { return false }
        if !transports.isEmpty, !transports.contains(c.endpoint.transport) { return false }
        return true
    }
}

struct UndecidedCache {
    var fingerprint = 0
    var computedAt = Date.distantPast
    var byKey: [UInt64: Bool] = [:]
}

struct AnalysisCache {
    var revision = -1
    var computedAt = Date.distantPast
    var comparison: RuleComparison?
    var suggestions: [RuleSuggestion]?
    var byRule: [UUID: RuleSuggestionKind] = [:]
    var explanations: [UUID: String] = [:]
}

struct TrafficCache {
    struct Key: Hashable {
        var range: TrafficRange
        var appID: String?
    }

    var version = -1
    var reports: [Key: TrafficReport] = [:]
    var contexts: [Key: TrafficContext] = [:]
    var appChoices: [TrafficRange: [AppIdentity]] = [:]
}

nonisolated enum GroupLocation {
    struct CityKey: Hashable {
        var countryCode: String, region: String?, city: String
        init(_ geo: GeoLocation) { countryCode = geo.countryCode; region = geo.region; city = geo.city }
    }

    static func text(for connections: [Connection], groupedByCountry: Bool) -> String {
        let places = connections.compactMap(\.endpoint.geo)
        let distinct = Set(places.map(CityKey.init))
        return text(connections: connections.count, located: places.count, countries: Set(places.map(\.countryCode)).count,
                    places: distinct.count, cities: Set(places.lazy.filter(\.hasCity).map(CityKey.init)).count,
                    first: places.first, groupedByCountry: groupedByCountry)
    }

    static func countryCodes(of connections: [Connection]) -> [String] {
        Set(connections.compactMap(\.endpoint.geo).filter { !$0.isLocal && $0.countryCode != "??" }.map(\.countryCode)).sorted()
    }

    static func text(connections: Int, located: Int, countries: Int, places: Int, cities: Int, first: GeoLocation?, groupedByCountry: Bool) -> String {
        if groupedByCountry {
            let servers = tr("\(connections) servers")
            return cities > 1 ? [servers, tr("\(cities) cities")].joined(separator: ", ") : servers
        }
        guard countries <= 1 else { return tr("\(countries) countries") }
        guard let first else { return tr("Unknown") }
        guard !first.isLocal else { return tr("Local network") }
        let oneCityForAll = cities == 1 && places == 1 && located == connections
        return oneCityForAll ? first.shortName : first.countryTitle
    }
}
