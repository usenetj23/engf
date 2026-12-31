import SwiftUI
import ENGFCore

@dynamicMemberLookup
nonisolated struct MonitorRow: Identifiable, Sendable {
    enum Kind { case server, group }

    struct Moved: Sendable, Equatable {
        var sent: UInt64, received: UInt64, opened: Int
    }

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
        var servers = [MonitorRow]()
        var shared: SharedConnection?
        var moved: Moved?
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

    static func groupNoun(_ grouping: ConnectionGrouping) -> String {
        switch grouping {
        case .apps: tr("Application")
        case .domains: tr("Domain")
        case .countries: tr("Country")
        case .direction: tr("Direction")
        case .network: tr("Network")
        case .helper: tr("Helper")
        case .flat: tr("Connection")
        }
    }
}

nonisolated extension MonitorRow.Fields {
    var connection: Connection? { shared?.connection }
    var isListeningOnly: Bool { listening != nil || (isGroup && !servers.isEmpty && servers.allSatisfy { $0.listening != nil }) }
    var isGroup: Bool { kind == .group }
    var ruleRank: Int {
        if isUndecided || undecidedCount > 0 { return 3 }
        return switch verdict { case .allowed: 0; case .mixed: 1; case .denied, .wouldDeny: 2 }
    }
}
