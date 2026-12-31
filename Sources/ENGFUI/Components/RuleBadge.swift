import SwiftUI
import ENGFCore

public struct RuleBadge: View {
    public enum Kind: Sendable, Hashable { case allowed, denied, mixed, wouldDeny }

    let kind: Kind
    let size: CGFloat
    let showsLabel: Bool

    public init(_ kind: Kind, size: CGFloat = 15, showsLabel: Bool = false) {
        (self.kind, self.size, self.showsLabel) = (kind, size, showsLabel)
    }

    public init(action: RuleAction, size: CGFloat = 15, showsLabel: Bool = false) {
        self.init(action == .deny ? Kind.denied : .allowed, size: size, showsLabel: showsLabel)
    }

    var title: String {
        switch kind {
        case .allowed: tr("Allowed")
        case .denied: tr("Denied")
        case .mixed: tr("Mixed")
        case .wouldDeny: tr("Would be denied")
        }
    }

    private var labelColor: Color {
        switch kind {
        case .allowed: Theme.allowed
        case .denied, .wouldDeny: Theme.denied
        case .mixed: .secondary
        }
    }

    public var body: some View {
        HStack(spacing: Theme.Spacing.xs) {
            mark.frame(width: size, height: size)
            if showsLabel { Text(title).foregroundStyle(labelColor) }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
    }

    @ViewBuilder private var mark: some View {
        switch kind {
        case .allowed: symbol("checkmark.circle.fill", Theme.allowed)
        case .denied: symbol("minus.circle.fill", Theme.denied)
        case .wouldDeny: symbol("minus.circle", Theme.denied)
        case .mixed: HalfAndHalf()
        }
    }

    private func symbol(_ name: String, _ color: Color) -> some View {
        Image(systemName: name).resizable().scaledToFit().foregroundStyle(color)
    }

    private struct HalfAndHalf: View {
        var body: some View {
            Circle().fill(Theme.denied).overlay {
                Circle().trim(from: 0, to: 0.5).rotation(.degrees(90)).fill(Theme.allowed)
            }
        }
    }
}
