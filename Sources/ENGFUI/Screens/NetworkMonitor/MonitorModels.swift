import SwiftUI
import ENGFCore

@dynamicMemberLookup
nonisolated struct MonitorRow: Identifiable, Sendable {
    enum Kind { case group, server }

    struct Fields: Sendable {
        var id: String
        var kind: Kind
        var grouping: ConnectionGrouping
        var title: String
        var subtitle: String?
        var app: AppIdentity?
        var countryCode: String?
        var verdict: RuleBadge.Kind
        var location: String
        var port: Int
        var portText: String
        var sent: UInt64
        var received: UInt64
        var lastSeen: Date
        var isLive: Bool
        var isIncoming: Bool
        var childCount: Int
        var servers: [MonitorRow] = []
        var shared: SharedConnection?
        var isUndecided = false
        var undecidedCount = 0
        var countryCodes: [String] = []
        var owner = ""
        var reputation: ThreatIntelVerdict.Status?
        var rate = RuleRate(up: 0, down: 0)
        var history: [RuleRate] = []
        var isGone = false
        var isNew = false
        var listening: ListeningSocket?
    }

    private final class Storage: @unchecked Sendable {
        var fields: Fields
        init(_ fields: Fields) { self.fields = fields }
    }

    private var storage: Storage

    init(_ fields: Fields) { storage = Storage(fields) }

    subscript<Value>(dynamicMember field: WritableKeyPath<Fields, Value>) -> Value {
        get { storage.fields[keyPath: field] }
        set {
            if !isKnownUniquelyReferenced(&storage) { storage = Storage(storage.fields) }
            storage.fields[keyPath: field] = newValue
        }
    }

    subscript<Value>(dynamicMember value: KeyPath<Fields, Value>) -> Value { storage.fields[keyPath: value] }

    var id: String { storage.fields.id }

    static func sum(_ rates: [RuleRate]) -> RuleRate {
        rates.reduce(RuleRate(up: 0, down: 0)) { RuleRate(up: $0.up + $1.up, down: $0.down + $1.down) }
    }
}

nonisolated extension MonitorRow.Fields {
    var connection: Connection? { shared?.connection }
    var isListeningOnly: Bool { listening != nil || (isGroup && !servers.isEmpty && servers.allSatisfy { $0.listening != nil }) }

    var ruleRank: Int {
        if isUndecided || undecidedCount > 0 { return 3 }
        return switch verdict { case .allowed: 0; case .mixed: 1; case .denied, .wouldDeny: 2 }
    }
    var isGroup: Bool { kind == .group }
}

nonisolated extension MonitorRow.Fields {
    private var program: AppIdentity? { shared?.connection.app ?? listening?.app }
    var application: String { program?.name ?? "" }
    var address: String { shared?.connection.endpoint.ip ?? listening?.address ?? "" }
    var protocolName: String { shared?.connection.endpoint.transport.title ?? (listening == nil ? "" : "TCP") }
    var applicationProtocol: String { shared?.connection.identifiedProtocol?.title ?? "" }
    var directionName: String { shared?.connection.direction.title ?? (listening == nil ? "" : TrafficDirection.incoming.title) }
    var localPort: Int { Int(connection?.endpoint.localPort ?? listening?.port ?? 0) }
    var interfaceName: String { shared?.connection.interface.displayName ?? "" }
    var stateName: String { shared?.connection.state.rawValue.capitalized ?? (listening == nil ? "" : "Listen") }
    var connections: Int { shared?.connection.connectionCount ?? servers.reduce(0) { $0 + $1.connections } }
    var total: UInt64 { sent &+ received }
    var firstSeen: Date { shared?.connection.firstSeen ?? servers.filter { $0.listening == nil }.map(\.firstSeen).min() ?? .distantPast }
    var decidedBy: String { shared.map { $0.connection.verdict.reason + RouteOutcome.suffix($0.connection.route) } ?? "" }
    var pid: Int { Int(connection?.pid ?? listening?.pid ?? 0) }
    var userName: String {
        guard let id = program?.userID else { return "" }
        return getpwuid(id).map { String(cString: $0.pointee.pw_name) } ?? String(id)
    }
    var bundleID: String { program?.bundleID ?? "" }
    var signature: String { program?.signing.summary ?? "" }
    var path: String { program?.path ?? "" }
    var totalRate: Double { rate.up + rate.down }
    var historyTotal: Double { history.reduce(0) { $0 + $1.up + $1.down } }
    var ruleID: UUID? {
        if let shared { return shared.connection.verdict.matchedRuleID }
        let first = servers.first?.ruleID
        return servers.allSatisfy { $0.ruleID == first } ? first : nil
    }
    var ruleIDText: String { ruleID.map { String($0.uuidString.prefix(8)) } ?? "" }
    var reputationText: String { reputation?.rawValue.capitalized ?? "" }
    var reputationRank: Int {
        switch reputation {
        case .malicious: 3
        case .suspicious: 2
        case .clean: 1
        case .error, nil: 0
        }
    }
}

enum MonitorEmptyReason: Equatable {
    case noConnections
    case outOfRange(TrafficRange)
    case noSearchResults(String)
    case focusedOnSeparator(String)
    case focusedOnRule(String)
    case focusedOnApp(AppRef)
    case filtered
    case viewScope(String)
}
