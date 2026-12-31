import ENGFCore
import SwiftUI

struct SymbolTile: View {
    let symbol: String
    var color = Theme.accent
    var size: CGFloat = 24

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.48, weight: .semibold))
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
            .accessibilityHidden(true)
    }
}

struct StatTrend: Equatable {
    enum Direction { case up, down, same }

    let direction: Direction
    let change: String
    let period: String

    var text: String { direction == .same ? tr("Same as \(period)") : tr("\(change) vs \(period)") }
    var symbol: String { switch direction { case .up: "arrow.up.right"; case .down: "arrow.down.right"; case .same: "equal" } }

    init(_ now: Double, before: Double, period: String) {
        self.period = period
        guard before > 0 else {
            direction = now > 0 ? .up : .same
            change = now > 0 ? tr("From none") : ""
            return
        }
        let ratio = now / before
        let percent = ((ratio - 1) * 100).rounded()
        direction = percent > 0 ? .up : percent < 0 ? .down : .same
        change = ratio >= 10 ? tr("\(Int(ratio.rounded())) times") : "\(percent > 0 ? "+" : "\u{2212}")\(Int(abs(percent)))%"
    }
}

extension TrafficRange {
    var previousTitle: String {
        switch self {
        case .m5: tr("previous 5 minutes"); case .m15: tr("previous 15 minutes"); case .h1: tr("previous hour"); case .h24: tr("previous 24 hours")
        case .d7: tr("previous 7 days"); case .d30: tr("previous 30 days"); case .m12: tr("previous 12 months")
        }
    }
}

struct StatTile: View {
    let symbol: String
    let label: String
    let value: String
    var color: Color = .secondary
    var trend: StatTrend?
    var caption: String?
    var values: [Double] = []

    var body: some View {
        Card(padding: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                HStack(spacing: Theme.Spacing.s) {
                    SymbolTile(symbol: symbol, color: color)
                    Text(label).font(.callout.weight(.medium)).foregroundStyle(.secondary).lineLimit(1)
                }
                Text(value).font(.egStat).lineLimit(1).minimumScaleFactor(0.6)
                if let trend {
                    HStack(spacing: Theme.Spacing.xs) {
                        Image(systemName: trend.symbol).font(.caption2.weight(.bold)).foregroundStyle(color)
                        Text(trend.text).font(.caption).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.8)
                    }
                } else if let caption {
                    Text(caption).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                if !values.isEmpty {
                    Spacer(minLength: 0)
                    Sparkline(values: values, color: color).equatable().frame(height: 30)
                }
            }
            .tabularNumbers()
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
        .accessibilityValue([value, trend?.text ?? caption].compactMap { $0 }.joined(separator: ", "))
    }
}

struct CompactStat: View {
    let symbol: String
    let label: String
    let value: String
    var color = Theme.accent

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            SymbolTile(symbol: symbol, color: color, size: 18)
            Text(value).font(.callout.weight(.semibold)).tabularNumbers().lineLimit(1).minimumScaleFactor(0.7)
            Text(label).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Theme.Spacing.s)
        .background(Theme.cardBackground, in: RoundedRectangle(cornerRadius: Theme.Radius.stat, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Theme.Radius.stat, style: .continuous).strokeBorder(Theme.hairline.opacity(0.5)))
        .accessibilityElement(children: .combine)
    }
}

struct Sparkline: View, @MainActor Equatable {
    let values: [Double]
    let color: Color

    var body: some View {
        ZStack {
            Line(values: values, isFilled: true).fill(Theme.areaGradient(color))
            Line(values: values, isFilled: false).stroke(color, style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
        }
        .accessibilityHidden(true)
    }

    private nonisolated struct Line: Shape {
        let values: [Double]
        let isFilled: Bool

        func path(in rect: CGRect) -> Path {
            guard values.count > 1 else { return Path() }
            let peak = max(values.max() ?? 0, .leastNonzeroMagnitude), step = rect.width / CGFloat(values.count - 1)
            let points = values.enumerated().map { CGPoint(x: rect.minX + CGFloat($0.offset) * step, y: rect.maxY - 1 - CGFloat(max(0, $0.element) / peak) * (rect.height - 2)) }
            return Path { path in
                path.move(to: points[0])
                for (a, b) in zip(points, points.dropFirst()) {
                    let middle = (a.x + b.x) / 2
                    path.addCurve(to: b, control1: CGPoint(x: middle, y: a.y), control2: CGPoint(x: middle, y: b.y))
                }
                guard isFilled else { return }
                path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
                path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY))
                path.closeSubpath()
            }
        }
    }
}

struct MeterBar: View {
    let value: Double
    var second: Double = 0
    let total: Double
    var color = Theme.accent
    var secondColor = Theme.outgoing
    var height: CGFloat = 6

    var body: some View {
        GeometryReader { geometry in
            let width = geometry.size.width, scale = total > 0 ? width / total : 0
            let first = min(width, max(0, value * scale)), rest = min(width - first, max(0, second * scale))
            ZStack(alignment: .leading) {
                Capsule().fill(.quaternary.opacity(0.6))
                HStack(spacing: 0) {
                    Rectangle().fill(Theme.barGradient(color, from: .leading)).frame(width: first)
                    if second > 0 { Rectangle().fill(Theme.barGradient(secondColor, from: .trailing)).frame(width: rest) }
                }
                .clipShape(Capsule())
            }
        }
        .frame(height: height)
        .accessibilityHidden(true)
    }
}

struct RingGauge<Center: View>: View {
    struct Ring: Equatable {
        var share: Double
        var color: Color
    }

    let rings: [Ring]
    var lineWidth: CGFloat = 9
    @ViewBuilder let center: Center

    private static var opening: Double { 0.75 }

    var body: some View {
        ZStack {
            ForEach(Array(rings.enumerated()), id: \.offset) { index, ring in
                let share = min(max(ring.share.isFinite ? ring.share : 0, 0), 1)
                Group {
                    arc(1).stroke(.quaternary.opacity(0.7), style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                    if share > 0 {
                        arc(share).stroke(ring.color.gradient, style: StrokeStyle(lineWidth: lineWidth, lineCap: .round))
                    }
                }
                .padding(lineWidth / 2 + CGFloat(index) * (lineWidth + 4))
            }
            center
        }
        .aspectRatio(1, contentMode: .fit)
    }

    private func arc(_ share: Double) -> some Shape { Circle().trim(from: 0, to: Self.opening * share).rotation(.degrees(135)) }
}

struct ChartLegendItem: View {
    let name: String
    let color: Color
    var isLine = false

    var body: some View {
        HStack(spacing: Theme.Spacing.mark) {
            if isLine {
                HStack(spacing: Theme.Spacing.xxs) { ForEach(0..<3, id: \.self) { _ in Capsule().fill(color).frame(width: 4, height: 2) } }
            } else {
                Circle().fill(color).frame(width: 8, height: 8)
            }
            Text(name).font(.caption).foregroundStyle(.secondary)
        }
        .fixedSize()
        .accessibilityHidden(true)
    }
}

extension View {
    func chartTooltip() -> some View {
        padding(.horizontal, 10).padding(.vertical, Theme.Spacing.s)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: Theme.Radius.stat, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Theme.Radius.stat, style: .continuous).strokeBorder(Theme.hairline, lineWidth: 0.5))
            .shadow(color: .black.opacity(0.15), radius: 8, y: 3)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}
