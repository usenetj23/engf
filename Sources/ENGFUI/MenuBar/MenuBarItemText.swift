import SwiftUI
import ENGFCore

enum MenuBarItemText {
    struct Entry: Equatable {
        var arrow: String?
        var value: String
        var unit: String
        var isUpload = false
    }

    static let longestProfile = 8
    static let badgeLimit = 9

    static func speedRows(style: MenuBarItemStyle, sent: Double, received: Double) -> [[Entry]] {
        let up = Formatting.rateParts(sent), down = Formatting.rateParts(received)
        let both = style.speedDirection == .both
        let withArrows = !both || style.speedLayout == .inline
        let upEntry = Entry(arrow: withArrows ? "↑" : nil, value: up.value, unit: up.unit, isUpload: true)
        let downEntry = Entry(arrow: withArrows ? "↓" : nil, value: down.value, unit: down.unit)
        switch (style.speedDirection, style.speedLayout) {
        case (.upload, _): return [[upEntry]]
        case (.download, _): return [[downEntry]]
        case (.both, .stacked): return [[upEntry], [downEntry]]
        case (.both, .inline): return [[upEntry, downEntry]]
        }
    }

    static func badge(_ count: Int) -> String { count > badgeLimit ? "\(badgeLimit)+" : String(count) }

    static func shortProfile(_ name: String) -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.count > longestProfile ? String(trimmed.prefix(longestProfile - 1)) + "…" : trimmed
    }
}

enum MenuBarTone: Equatable {
    case lockdown, alert, paused, filterOff, active

    static func of(_ state: MenuBarItemState) -> MenuBarTone {
        if state.locked { return .lockdown }
        if state.alerts > 0 { return .alert }
        if state.paused { return .paused }
        if !state.filtering { return .filterOff }
        return .active
    }

    var color: Color {
        switch self {
        case .lockdown: Theme.denied
        case .alert: Theme.attention
        case .paused: .secondary
        case .filterOff: .secondary
        case .active: Theme.allowed
        }
    }
}
