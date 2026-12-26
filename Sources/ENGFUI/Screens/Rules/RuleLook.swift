import ENGFCore
import SwiftUI


extension RuleAction {
    private var look: (symbol: String, color: Color) {
        switch self {
        case .allow: ("checkmark.circle.fill", Theme.allowed)
        case .deny: ("minus.circle.fill", Theme.denied)
        case .ask: ("questionmark.circle.fill", Theme.attention)
        case .pass: ("arrow.down.circle.fill", Color.secondary)
        }
    }

    var symbolName: String { look.symbol }
    var tint: Color { look.color }
}

struct RuleActionIcon: View {
    let action: RuleAction
    var size: CGFloat = 15

    var body: some View {
        let name = action.title
        Image(systemName: action.symbolName).font(.system(size: size)).foregroundStyle(action.tint)
            .accessibilityLabel(name).help(name)
    }
}

extension NetworkInterface.Kind {
    static let allKinds: [Self] = [.wifi, .ethernet, .vpn, .loopback, .other]

    var displayTitle: String {
        switch self {
        case .wifi: "Wi-Fi"
        case .ethernet: "Ethernet"
        case .vpn: "VPN"
        case .loopback: "Loopback"
        case .other: "Other"
        }
    }
}

extension InterfaceMatcher {
    var displayTitle: String {
        if case .named(let name) = self { return name }
        if case .kind(let kind) = self { return kind.displayTitle }
        return "Any interface"
    }
}

extension DirectionMatcher {
    var accessibilityTitle: String { self == .both ? "Both directions" : title }

    var tint: NSColor {
        switch self {
        case .outgoing: .secondaryLabelColor
        case .incoming: NSColor(Theme.incoming)
        case .both: NSColor(Theme.bothDirections)
        }
    }
}

extension TrafficDirection {
    nonisolated var matcher: DirectionMatcher { self == .incoming ? .incoming : .outgoing }
}

extension CellContent.Part {
    static func direction(_ direction: DirectionMatcher) -> Self { .tag(direction.title, color: direction.tint) }
}

extension CellContent {
    static func direction(_ direction: DirectionMatcher) -> CellContent {
        CellContent(parts: [.direction(direction)], help: direction.accessibilityTitle, label: direction.accessibilityTitle)
    }

    static let directionWidth: CGFloat = 80, directionMinimum: CGFloat = 74
}

extension RuleSuggestionKind {
    private var presentation: (tone: TagLabel.Tone, summary: String) {
        switch self {
        case .redundant: (.neutral, "redundant")
        case .unreachable: (.warning, "never reached")
        case .appMissing: (.danger, "for an app that is no longer installed")
        case .unused: (.warning, "unused")
        case .programChanged: (.warning, "for a program that changed since the rule was made")
        case .noIdentityCheck: (.warning, "allowing any program at a path")
        case .idlePriority: (.neutral, "with a priority that changes nothing")
        }
    }

    var tone: TagLabel.Tone { presentation.tone }
    var pluralSummary: String { presentation.summary }
}
