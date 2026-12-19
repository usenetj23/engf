import SwiftUI

public struct LiveDot: View {
    let isLive: Bool
    let color: Color
    let size: CGFloat
    let pulses: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(isLive: Bool = true, color: Color = Theme.allowed, size: CGFloat = 8, pulses: Bool = true) {
        (self.isLive, self.color, self.size, self.pulses) = (isLive, color, size, pulses)
    }

    private var showsRing: Bool { isLive && pulses && !reduceMotion }

    public var body: some View {
        Circle()
            .fill(isLive ? color : Color.secondary.opacity(0.5))
            .frame(width: size, height: size)
            .background { if showsRing { Ring(color: color, size: size) } }
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }

    private struct Ring: View {
        let color: Color
        let size: CGFloat
        @State private var isExpanded = false

        var body: some View {
            Circle()
                .fill(color.opacity(0.5))
                .frame(width: size, height: size)
                .scaleEffect(isExpanded ? 2.4 : 1)
                .opacity(isExpanded ? 0 : 0.8)
                .animation(.easeOut(duration: 1.6).repeatForever(autoreverses: false), value: isExpanded)
                .onAppear { isExpanded = true }
        }
    }
}
