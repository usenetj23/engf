import Foundation
import ENGFCore

public enum ConnectionGrouping: String, CaseIterable, Sendable, Hashable, Identifiable {
    case apps, domains, countries, direction, network, helper, flat
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .apps: tr("Apps")
        case .domains: tr("Domains")
        case .countries: tr("Countries")
        case .direction: tr("Direction")
        case .network: tr("Network")
        case .helper: tr("Helper")
        case .flat: tr("None")
        }
    }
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
    nonisolated static func networkTitle(_ key: String) -> String { key == "local" ? tr("Local Network") : tr("Internet") }

    nonisolated static func helperKey(_ app: AppIdentity) -> String { app.helperBundleID ?? app.helperName ?? "none" }
    nonisolated static func helperTitle(_ app: AppIdentity) -> String { app.helperName ?? app.helperBundleID ?? tr("No Helper") }
}

public struct ConnectionGroup: Identifiable, Hashable, Sendable {
    public let id: String
    public let grouping: ConnectionGrouping
    public let title: String
    public let app: AppIdentity?
    public let countryCode: String?
    public let connections: [Connection]
    public let bytesSent: UInt64
    public let bytesReceived: UInt64
    public let totalConnections: Int
    public let lastSeen: Date
    public let isLive: Bool
    public let verdict: RuleBadge.Kind
    public let locationSummary: String

    private init(key: String, grouping: ConnectionGrouping, members: [Connection]) {
        let first = members[0]
        id = "\(grouping.rawValue):\(key)"
        self.grouping = grouping
        title = Self.title(of: first, key: key, by: grouping)
        app = grouping == .apps ? first.app : nil
        countryCode = grouping == .countries ? key : nil
        connections = members
        var sent: UInt64 = 0, received: UInt64 = 0, opened = 0, denied = 0, newest = Date.distantPast, live = false
        for c in members {
            sent += c.bytesSent
            received += c.bytesReceived
            opened += c.connectionCount
            if c.isDenied { denied += 1 }
            newest = max(newest, c.lastSeen)
            live = live || c.isLive
        }
        (bytesSent, bytesReceived, totalConnections, lastSeen, isLive) = (sent, received, opened, newest, live)
        verdict = RuleBadge.Kind(denied: denied, of: members.count)
        locationSummary = GroupLocation.text(for: members, groupedByCountry: grouping == .countries)
    }

    static func grouping(_ list: [Connection], by grouping: ConnectionGrouping) -> [ConnectionGroup] {
        var members: [String: [Connection]] = [:]
        var keys: [String] = []
        for c in list {
            let key = key(of: c, by: grouping)
            if members[key] == nil { keys.append(key) }
            members[key, default: []].append(c)
        }
        return keys.map { ConnectionGroup(key: $0, grouping: grouping, members: members[$0] ?? []) }
    }

    private static func key(of c: Connection, by grouping: ConnectionGrouping) -> String {
        switch grouping {
        case .apps: c.app.id
        case .domains: DomainName.baseDomain(of: c.endpoint.displayHost)
        case .countries: c.endpoint.geo?.countryCode ?? "??"
        case .direction: c.direction.rawValue
        case .network: ConnectionGrouping.networkKey(c.endpoint)
        case .helper: ConnectionGrouping.helperKey(c.app)
        case .flat: c.id
        }
    }

    private static func title(of first: Connection, key: String, by grouping: ConnectionGrouping) -> String {
        switch grouping {
        case .apps: first.app.name
        case .domains: key
        case .countries: first.endpoint.geo?.countryTitle ?? tr("Unknown location")
        case .direction: first.direction.title
        case .network: ConnectionGrouping.networkTitle(key)
        case .helper: ConnectionGrouping.helperTitle(first.app)
        case .flat: first.endpoint.displayHost
        }
    }
}
