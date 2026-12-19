import ENGFCore
import Foundation

enum RulesScope: Hashable {
    case all
    case group(UUID)
    case smart(RuleSmartList)
}

enum ActionFilter: String, CaseIterable, Identifiable {
    case all, allow, deny, ask

    var id: String { rawValue }
    var action: RuleAction? { RuleAction(rawValue: rawValue) }
    var title: String { action?.title ?? "All" }

    func accepts(_ candidate: RuleAction) -> Bool {
        guard let action else { return true }
        return action == candidate
    }
}

enum QuickFilter: String, CaseIterable, Identifiable {
    case none, suggestions, disabled, temporary, priority, unapproved

    var id: String { rawValue }

    private var look: (title: String, symbol: String) {
        switch self {
        case .none: ("All Rules", "list.bullet")
        case .suggestions: ("With Tidy Up Suggestions", "wand.and.sparkles")
        case .disabled: ("Turned Off", "poweroff")
        case .temporary: ("Temporary (Has an Expiry)", "clock")
        case .priority: ("Priority Rules", "arrow.up.to.line")
        case .unapproved: ("Unapproved (Auto-Made)", "hand.raised")
        }
    }

    var title: String { look.title }
    var symbolName: String { look.symbol }

    func keeps(_ row: RuleRow) -> Bool {
        switch self {
        case .none: true
        case .suggestions: row.suggestion != nil
        case .disabled: row.isInert
        case .temporary: row.rule.lifetime != .forever
        case .priority: row.rule.isPriority
        case .unapproved: row.rule.isUnapproved
        }
    }
}
