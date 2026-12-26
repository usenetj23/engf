import SwiftUI
import AppKit
import ENGFCore

public enum Theme {
    public static var allowed: Color { .green }
    public static var denied: Color { .red }
    public static var incoming: Color { .blue }
    public static var outgoing: Color { .orange }
    public static var bothDirections: Color { .purple }

    public static var accent: Color { .accentColor }
    public static var attention: Color { .orange }
    public static var secondaryText: Color { .secondary }
    public static let problem = Color.red
    public static let information = Color.blue

    public static var canvas: Color { Color(nsColor: .windowBackgroundColor) }
    public static var cardBackground: Color { Color(nsColor: .controlBackgroundColor) }
    public static var hairline: Color { Color(nsColor: .separatorColor) }

    public static func color(for group: GroupColor) -> Color {
        switch group {
        case .blue: .blue
        case .purple: .purple
        case .orange: .orange
        case .gray: .gray
        case .green: .green
        case .red: .red
        case .teal: .teal
        case .pink: .pink
        case .indigo: .indigo
        case .yellow: .yellow
        case .mint: .mint
        case .cyan: .cyan
        case .brown: .brown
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
}

public extension Color {
    init(hex: String) {
        var digits = Substring(hex.trimmingCharacters(in: .whitespaces))
        if digits.first == "#" { digits = digits.dropFirst() }
        guard digits.count == 6, let rgb = UInt32(digits, radix: 16) else {
            self = .gray
            return
        }
        func channel(_ shift: UInt32) -> Double { Double((rgb >> shift) & 0xFF) / 255 }
        self.init(.sRGB, red: channel(16), green: channel(8), blue: channel(0), opacity: 1)
    }
}
