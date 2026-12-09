import SwiftUI
import ENGFCore

nonisolated struct MonitorRow: Identifiable, Sendable {
    enum Kind { case group, server }

    let id: String
    let kind: Kind
    let grouping: ConnectionGrouping
    let title: String
    let subtitle: String?
    let app: AppIdentity?
    let countryCode: String?
    let verdict: RuleBadge.Kind
    let location: String
    let port: Int
    let portText: String
    let sent: UInt64
    let received: UInt64
    let lastSeen: Date
    let isLive: Bool
    let isIncoming: Bool
    let childCount: Int
    var servers: [MonitorRow] = []
    let connection: Connection?
    var isUndecided = false
    var undecidedCount = 0
    var countryCodes: [String] = []

    var ruleRank: Int {
        if isUndecided || undecidedCount > 0 { return 3 }
        return switch verdict { case .allowed: 0; case .mixed: 1; case .denied, .wouldDeny: 2 }
    }
    var isGroup: Bool { kind == .group }
}

enum MonitorEmptyReason: Equatable {
    case noConnections
    case outOfRange(TrafficRange)
    case noSearchResults(String)
    case focusedOnSeparator(String)
    case focusedOnRule(String)
    case focusedOnApp(AppRef)
    case filtered
}
