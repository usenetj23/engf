import SwiftUI
import ENGFCore

extension OperatingMode {
    var tint: Color {
        switch self {
        case .alert: Theme.accent
        case .silentAllow: Theme.allowed
        case .silentDeny: Theme.denied
        }
    }
}

extension View {
    func panelSurface() -> some View {
        let outline = RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous)
        return background(Theme.cardBackground, in: outline)
            .overlay(outline.strokeBorder(Theme.hairline, lineWidth: 0.5))
    }

    func panelBackground(height: CGFloat) -> some View {
        padding(.horizontal, 10)
            .frame(maxWidth: .infinity, minHeight: height, maxHeight: height, alignment: .leading)
            .panelSurface()
            .contentShape(RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous))
    }

    func panelTileControls() -> some View {
        menuStyle(.button).menuIndicator(.hidden).buttonStyle(.plain)
    }
}
