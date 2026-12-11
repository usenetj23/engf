import SwiftUI
import ENGFCore

enum RuleSmartList: String, Hashable, CaseIterable, Identifiable {
    case active
    case allowed
    case denied
    case broad
    case recentChanges
    case recentlyUsed
    case temporary
    case unapproved

    var id: String { rawValue }

    static let recentWindow: TimeInterval = 7 * 24 * 60 * 60

    static let usedWindow: TimeInterval = 30 * 60

    var title: String {
        switch self {
        case .active: "Active"
        case .allowed: "Allowed"
        case .denied: "Denied"
        case .broad: "Any Server and Port"
        case .recentChanges: "Recent Changes"
        case .recentlyUsed: "Recently Used"
        case .temporary: "Temporary"
        case .unapproved: "Unapproved"
        }
    }

    var symbolName: String {
        switch self {
        case .active: "bolt.circle.fill"
        case .allowed: RuleAction.allow.symbolName
        case .denied: RuleAction.deny.symbolName
        case .broad: "globe"
        case .recentChanges: "clock"
        case .recentlyUsed: "clock.arrow.circlepath"
        case .temporary: "hourglass"
        case .unapproved: "questionmark.square.dashed"
        }
    }

    var tint: Color {
        switch self {
        case .active: Theme.accent
        case .allowed: RuleAction.allow.tint
        case .unapproved: Theme.incoming
        case .denied: RuleAction.deny.tint
        case .broad: Theme.outgoing
        case .recentChanges, .recentlyUsed: Theme.outgoing
        case .temporary: Theme.allowed
        }
    }

    var help: String {
        switch self {
        case .active: "Rules a live connection matched right now. Stays empty while connections are only monitored, without a filter."
        case .allowed: "Rules whose action is Allow."
        case .denied: "Rules whose action is Deny."
        case .broad: "Rules for any server and any port."
        case .recentChanges: "Rules added or modified in the last seven days."
        case .recentlyUsed: "Rules that matched a connection in the last 30 minutes. Stays empty while connections are only monitored, without a filter."
        case .temporary: "Rules with a lifetime: until quit, until restart, or until a date."
        case .unapproved: "Rules the app made on your behalf that you have not reviewed yet."
        }
    }

    var needsFilter: Bool { self == .active || self == .recentlyUsed }

    func matches(_ row: RuleRow, now: Date = Date(), changes: RecentChangesMode = .added) -> Bool {
        switch self {
        case .active:
            return row.traffic?.isActive == true
        case .allowed:
            return row.rule.action == .allow
        case .denied:
            return row.rule.action == .deny
        case .broad:
            return !row.isBlocklist && row.rule.condition.server == .any && row.rule.condition.port == .any
        case .recentChanges:
            let cutoff = now.addingTimeInterval(-Self.recentWindow)
            switch changes {
            case .added:
                return row.rule.createdAt >= cutoff
            case .modified:
                return (row.rule.modifiedAt ?? row.rule.createdAt) >= cutoff
            }
        case .recentlyUsed:
            let cutoff = now.addingTimeInterval(-Self.usedWindow)
            if let traffic = row.traffic, traffic.lastSeen >= cutoff { return true }
            guard let last = row.rule.lastMatchedAt else { return false }
            return last >= cutoff
        case .temporary:
            return row.rule.lifetime != .forever
        case .unapproved:
            return row.rule.isUnapproved
        }
    }
}

enum RecentChangesMode: String, CaseIterable, Identifiable {
    case added
    case modified

    var id: String { rawValue }

    var title: String {
        switch self {
        case .added: "Added"
        case .modified: "Modified"
        }
    }
}
