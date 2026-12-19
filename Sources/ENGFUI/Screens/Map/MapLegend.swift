import SwiftUI

struct MapLegend: View {
    @Environment(\.colorScheme) private var colorScheme
    let showsLines: Bool
    let groupsCities: Bool
    let creditsDBIP: Bool

    var body: some View {
        let look = colorScheme == .dark ? GlobeLook.dark : .light
        HStack(spacing: Theme.Spacing.l) {
            if showsLines {
                Self.line("Allowed", color: GlobeLook.color(look.allowedLine), dash: [])
                Self.line("Denied", color: GlobeLook.color(look.deniedLine), dash: [4, 3])
            }
            Label("Dot size shows connections", systemImage: "circle.fill").labelStyle(DotLabelStyle())
            if groupsCities { Label("Stacked dots group nearby cities", systemImage: "circle.circle.fill").labelStyle(DotLabelStyle()) }
            Spacer(minLength: 0)
            if creditsDBIP { Text("Cities by DB-IP").foregroundStyle(.tertiary) }
        }
        .font(.caption)
        .padding(.horizontal, Theme.Spacing.m)
        .padding(.vertical, Theme.Spacing.s)
    }

    private static func line(_ meaning: String, color: Color, dash: [CGFloat]) -> some View {
        HStack(spacing: Theme.Spacing.row) {
            Stroke().stroke(color, style: StrokeStyle(lineWidth: 2, lineCap: .round, dash: dash)).frame(width: 22, height: 6).accessibilityHidden(true)
            Text(meaning).foregroundStyle(.secondary)
        }
    }

    nonisolated private struct Stroke: Shape {
        func path(in rect: CGRect) -> Path {
            var path = Path()
            path.move(to: CGPoint(x: rect.minX + 1, y: rect.midY))
            path.addLine(to: CGPoint(x: rect.maxX - 1, y: rect.midY))
            return path
        }
    }

    private struct DotLabelStyle: LabelStyle {
        func makeBody(configuration label: LabelStyleConfiguration) -> some View {
            HStack(spacing: Theme.Spacing.row) { label.icon.font(.system(size: 7)).foregroundStyle(Theme.accent); label.title.foregroundStyle(.secondary) }
        }
    }
}
