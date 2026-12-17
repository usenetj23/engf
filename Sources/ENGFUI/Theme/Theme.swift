import SwiftUI
import AppKit
import ENGFCore

public enum Theme {
    public static let allowed = Color.green
    public static let denied = Color.red
    public static let incoming = Color.blue
    public static let outgoing = Color.orange
    public static let accent = Color.accentColor
    public static let attention = Color.orange
    public static let secondaryText = Color.secondary
    public static let cardBackground = Color(nsColor: .controlBackgroundColor)
    public static let canvas = Color(nsColor: .windowBackgroundColor)
    public static let hairline = Color(nsColor: .separatorColor)

    public static func color(for group: GroupColor) -> Color {
        switch group {
        case .blue: .blue; case .purple: .purple; case .orange: .orange; case .gray: .gray; case .green: .green
        case .red: .red; case .teal: .teal; case .pink: .pink; case .indigo: .indigo; case .yellow: .yellow
        case .mint: .mint; case .cyan: .cyan; case .brown: .brown
        case .coral: Color(red: 1.0, green: 0.45, blue: 0.38)
        case .lime: Color(red: 0.6, green: 0.8, blue: 0.2)
        case .navy: Color(red: 0.12, green: 0.23, blue: 0.54)
        case .maroon: Color(red: 0.6, green: 0.16, blue: 0.24)
        case .lavender: Color(red: 0.68, green: 0.6, blue: 0.95)
        case .olive: Color(red: 0.5, green: 0.52, blue: 0.2)
        case .sand: Color(red: 0.82, green: 0.7, blue: 0.5)
        }
    }

    public static func tileColor(_ hex: String) -> Color { Color(hex: hex) }

    static let chartSlots: [Color] = [("257DE0", "338CED"), ("F47230", "E76624"), ("00B894", "00A888"), ("F2A600", "D28E05"), ("EE7FAC", "E24D8B"), ("008A17", "0AAC23")]
        .map { light, dark in
            Color(nsColor: NSColor(name: nil) { NSColor(Color(hex: $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light)) })
        }

    static func areaGradient(_ color: Color, opacity: Double = areaOpacity, peak: Double = 1) -> LinearGradient {
        LinearGradient(colors: [color.opacity(opacity), color.opacity(opacity * 0.06)], startPoint: UnitPoint(x: 0.5, y: 1 - peak), endPoint: .bottom)
    }

    static let areaOpacity = 0.32

    static func barGradient(_ color: Color, from start: UnitPoint = .bottom) -> LinearGradient {
        LinearGradient(colors: [color.opacity(0.62), color], startPoint: start, endPoint: UnitPoint(x: 1 - start.x, y: 1 - start.y))
    }

    static let gridLine = StrokeStyle(lineWidth: 0.5, dash: [3, 4])

    public enum Spacing {
        public static let xxs: CGFloat = 2
        public static let xs: CGFloat = 4
        public static let s: CGFloat = 8
        public static let m: CGFloat = 12
        public static let l: CGFloat = 16
        public static let xl: CGFloat = 24
        public static let xxl: CGFloat = 32
        public static let screen: CGFloat = 16
    }
    public enum Radius {
        public static let card: CGFloat = 14
        public static let small: CGFloat = 8
        public static let panel: CGFloat = 16
        public static let tile: CGFloat = 0.24
        public static let floating: CGFloat = 22
    }
}

public extension Color {
    init(hex: String) {
        var s = hex.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("#") { s.removeFirst() }
        guard s.count == 6, let v = UInt32(s, radix: 16) else { self = .gray; return }
        self.init(.sRGB, red: Double((v >> 16) & 0xff) / 255, green: Double((v >> 8) & 0xff) / 255, blue: Double(v & 0xff) / 255, opacity: 1)
    }
}

public extension Font {
    static let egMono = Font.system(.body, design: .monospaced)
    static let egMonoSmall = Font.system(.callout, design: .monospaced)
    static let egSectionTitle = Font.system(.subheadline, design: .default, weight: .semibold)
    static let egStat = Font.system(size: 26, weight: .semibold, design: .default).monospacedDigit()
}

public extension View {
    func tabularNumbers() -> some View { monospacedDigit() }

    @ViewBuilder
    func floatingGlass(cornerRadius: CGFloat = Theme.Radius.floating, liftedShadow: Bool = false) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        if #available(macOS 26, *) {
            if liftedShadow {
                glassEffect(.regular, in: shape).floatingShadow()
            } else {
                glassEffect(.regular, in: shape)
            }
        } else {
            background(.regularMaterial, in: shape)
                .overlay(shape.strokeBorder(Theme.hairline, lineWidth: 0.5))
                .floatingShadow()
        }
    }

    private func floatingShadow() -> some View { shadow(color: .black.opacity(0.18), radius: 18, y: 8) }

    @ViewBuilder
    func glassButton(prominent: Bool = false) -> some View {
        if #available(macOS 26, *) {
            if prominent { buttonStyle(.glassProminent) } else { buttonStyle(.glass) }
        } else {
            if prominent { buttonStyle(.borderedProminent) } else { buttonStyle(.bordered) }
        }
    }
}
