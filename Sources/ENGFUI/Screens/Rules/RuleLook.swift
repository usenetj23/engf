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
        case .wifi: tr("Wi-Fi")
        case .ethernet: tr("Ethernet")
        case .vpn: tr("VPN")
        case .loopback: tr("Loopback")
        case .other: tr("Other")
        }
    }
}

extension InterfaceMatcher {
    var displayTitle: String {
        if case .named(let name) = self { return name }
        if case .kind(let kind) = self { return kind.displayTitle }
        return tr("Any interface")
    }
}

extension DirectionMatcher {
    var accessibilityTitle: String { self == .both ? tr("Both directions") : title }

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
    var tone: TagLabel.Tone {
        switch self {
        case .redundant, .idlePriority: .neutral
        case .unreachable, .unused, .programChanged, .noIdentityCheck: .warning
        case .appMissing: .danger
        }
    }
}
