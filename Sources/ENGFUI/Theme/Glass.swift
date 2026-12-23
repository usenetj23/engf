import SwiftUI

public extension View {
    func tabularNumbers() -> some View { monospacedDigit() }

    @ViewBuilder
    func floatingGlass(cornerRadius: CGFloat = Theme.Radius.floating, liftedShadow: Bool = false) -> some View {
        let outline = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        if #available(macOS 26, *) {
            glassEffect(.regular, in: outline).modifier(FloatingShadow(isOn: liftedShadow))
        } else {
            background(.regularMaterial, in: outline)
                .overlay { outline.strokeBorder(Theme.hairline, lineWidth: 0.5) }
                .modifier(FloatingShadow(isOn: true))
        }
    }

    func glassButton(prominent: Bool = false) -> some View { modifier(GlassButtonStyle(isProminent: prominent)) }

    func drawnAsActive() -> some View { environment(\.appearsActive, true) }
}

private struct GlassButtonStyle: ViewModifier {
    let isProminent: Bool

    func body(content: Content) -> some View {
        if #available(macOS 26, *) {
            if isProminent { content.buttonStyle(.glassProminent) } else { content.buttonStyle(.glass) }
        } else if isProminent {
            content.buttonStyle(.borderedProminent)
        } else {
            content.buttonStyle(.bordered)
        }
    }
}

private struct FloatingShadow: ViewModifier {
    let isOn: Bool

    func body(content: Content) -> some View {
        if isOn {
            content.shadow(color: .black.opacity(0.18), radius: 18, y: 8)
        } else {
            content
        }
    }
}
