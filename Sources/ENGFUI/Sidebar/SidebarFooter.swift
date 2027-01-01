import SwiftUI
import ENGFCore

struct SidebarFooter: View {
    static let minimumWidth: CGFloat = 210

    @Environment(AppModel.self) private var model
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        VStack(spacing: Theme.Spacing.s) {
            statusCard
            settingsButton
        }
        .padding(Theme.Spacing.m)
        .frame(minWidth: Self.minimumWidth)
        .background(.bar)
    }

    private var statusCard: some View {
        let outline = RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
        return VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                LiveDot(isLive: model.status.isLive, pulses: false)
                Text(model.statusText)
                    .font(.callout.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !model.statusSubtitle.isEmpty {
                Text(model.statusSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.leading, Theme.Spacing.l)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(Theme.Spacing.m)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.cardBackground, in: outline)
        .overlay(outline.strokeBorder(Theme.hairline.opacity(0.5)))
        .accessibilityElement(children: .combine)
    }

    private var settingsButton: some View {
        Button(action: { openSettings() }) {
            Label(tr("Settings"), systemImage: "gearshape")
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .buttonStyle(.plain)
        .padding(.horizontal, Theme.Spacing.m)
        .padding(.vertical, Theme.Spacing.row)
    }
}
