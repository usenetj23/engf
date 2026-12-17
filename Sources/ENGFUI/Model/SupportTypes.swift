import Foundation
import ENGFCore

public enum ConnectionGrouping: String, CaseIterable, Sendable, Hashable, Identifiable {
    case apps, domains, countries, direction, network, helper, flat
    public var id: String { rawValue }
    public var title: String { self == .flat ? "None" : rawValue.capitalized }
    public var symbolName: String {
        switch self {
        case .apps: "square.grid.2x2"
        case .domains: "globe"
        case .countries: "flag"
        case .direction: "arrow.up.arrow.down"
        case .network: "network"
        case .helper: "gearshape.2"
        case .flat: "list.bullet"
        }
    }

    nonisolated static func networkKey(_ endpoint: Endpoint) -> String { endpoint.isOnLocalNetwork ? "local" : "internet" }
    nonisolated static func networkTitle(_ key: String) -> String { key == "local" ? "Local Network" : "Internet" }

    nonisolated static func helperKey(_ app: AppIdentity) -> String { app.helperBundleID ?? app.helperName ?? "none" }
    nonisolated static func helperTitle(_ app: AppIdentity) -> String { app.helperName ?? app.helperBundleID ?? "No Helper" }
}

public struct ConnectionGroup: Identifiable, Hashable, Sendable {
    public var id: String
    public var grouping: ConnectionGrouping
    public var title: String
    public var app: AppIdentity?
    public var countryCode: String?
    public var connections: [Connection]
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public var totalConnections: Int
    public var lastSeen: Date
    public var isLive: Bool
    public var verdict: RuleBadge.Kind
    public var locationSummary: String
}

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
    public var allDenied: Bool { connections > 0 && denied >= connections }
    public var hasCity: Bool { !city.isEmpty }
    public var placeName: String {
        guard hasCity else { return country }
        if let region, region != city { return "\(city), \(region)" }
        return city
    }
}

public enum BlocklistCheck: Hashable, Sendable {
    case empty
    case blocked(listName: String, entry: String)
    case onDisabledList(listName: String)
    case clear
}

public struct ModelError: Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var title: String
    public var message: String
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
    public var title: String { isNew ? "New Rule" : "Edit Rule" }
}

public enum MonitorDecision: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
    case all, allowed, denied, undecided
    public var id: String { rawValue }
    public var title: String { switch self { case .all: "All Rules"; case .allowed: "Allowed"; case .denied: "Denied"; case .undecided: "Undecided" } }
}

public struct MonitorFilter: Hashable, Sendable, Codable {
    public enum Direction: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case all, outgoing, incoming
        public var id: String { rawValue }
        public var title: String { switch self { case .all: "Both Directions"; case .outgoing: "Outgoing"; case .incoming: "Incoming" } }
    }

    public enum State: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case all, listen, established, datagram, closed, blocked
        public var id: String { rawValue }
        public var title: String { self == .all ? "Any State" : rawValue.capitalized }
    }

    public enum Scope: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case all, localNetwork, internet
        public var id: String { rawValue }
        public var title: String { switch self { case .all: "Any Network"; case .localNetwork: "Local Network"; case .internet: "Internet" } }
    }

    public enum RunBy: String, CaseIterable, Sendable, Hashable, Identifiable, Codable {
        case anyone, me, system, otherUsers
        public var id: String { rawValue }
        public var title: String {
            switch self { case .anyone: "Anyone"; case .me: "Me"; case .system: "System"; case .otherUsers: "Other Users" }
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

    public func accepts(_ c: Connection) -> Bool {
        switch decision {
        case .all, .undecided: break
        case .allowed: if c.isDenied { return false }
        case .denied: if !c.isDenied { return false }
        }
        if state != .all && c.state.rawValue != state.rawValue { return false }
        if liveOnly && !c.isLive { return false }
        switch scope {
        case .all: break
        case .localNetwork: if !c.endpoint.isOnLocalNetwork { return false }
        case .internet: if c.endpoint.isOnLocalNetwork { return false }
        }
        if hidesNetworkExtensions, c.app.path.contains(".systemextension/") || c.app.path.contains(".appex/") { return false }
        if !runBy.accepts(c.app.userID) { return false }
        switch direction {
        case .all: break
        case .outgoing: if c.direction != .outgoing { return false }
        case .incoming: if c.direction != .incoming { return false }
        }
        if !transports.isEmpty && !transports.contains(c.endpoint.transport) { return false }
        for condition in conditions where !condition.accepts(c) { return false }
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
    var suggestions: [RuleSuggestion]?
    var byRule: [UUID: RuleSuggestionKind] = [:]
    var explanations: [UUID: String] = [:]
    var comparison: RuleComparison?
}

struct TrafficCache {
    struct Key: Hashable { var range: TrafficRange; var appID: String? }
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
        let geos = connections.compactMap(\.endpoint.geo)
        return text(connections: connections.count, located: geos.count, countries: Set(geos.map(\.countryCode)).count,
                    places: Set(geos.map(CityKey.init)).count, cities: Set(geos.lazy.filter(\.hasCity).map(CityKey.init)).count,
                    first: geos.first, groupedByCountry: groupedByCountry)
    }

    static func text(connections: Int, located: Int, countries: Int, places: Int, cities: Int, first: GeoLocation?, groupedByCountry: Bool) -> String {
        if groupedByCountry {
            return "\(connections) \(connections == 1 ? "server" : "servers")" + (cities > 1 ? ", \(cities) cities" : "")
        }
        if countries > 1 { return "\(countries) countries" }
        guard let first else { return "Unknown" }
        if first.isLocal { return "Local network" }
        return cities == 1 && places == 1 && located == connections ? first.shortName : first.country
    }
}
