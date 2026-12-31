import AppKit
import SwiftUI
import ENGFCore

enum HeldApps {
    static func updated(_ held: [AppTraffic], with latest: [AppTraffic], limit: Int) -> [AppTraffic] {
        let byID = Dictionary(latest.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let kept = held.map { byID[$0.id] ?? AppTraffic(app: $0.app, bytesIn: 0, bytesOut: 0) }
        let taken = Set(kept.map(\.id))
        return kept + latest.filter { !taken.contains($0.id) }.prefix(max(0, limit - kept.count))
    }
}

struct MenuBarActivityCard: View {
    @Environment(AppModel.self) private var model
    @State private var rows: [AppTraffic] = []
    @State private var selection: ClosedRange<Date>?

    var body: some View {
        let samples = model.trafficSeries(for: .m5)
        let latest = model.allApplicationTraffic(range: .m5, appID: nil)
        let showsRates = model.settings.panelRates.isShown(itemShowsSpeed: model.settings.showMenuBarIcon && model.settings.menuBarItem.speed)
        VStack(spacing: 0) {
            if showsRates { MenuBarRates().frame(height: MenuBarMetrics.chartRates) }
            MenuBarChart(samples: samples, selection: $selection)
                .frame(height: MenuBarMetrics.chart - (showsRates ? MenuBarMetrics.chartRates : 0))
                .help(selection == nil ? tr("Drag over the chart to list the apps for that part") : tr("Click the chart to clear the marked part"))
            HStack {
                if let selection {
                    Text(tr("\(selection.lowerBound.formatted(date: .omitted, time: .standard)) to \(selection.upperBound.formatted(date: .omitted, time: .standard))"))
                        .tabularNumbers()
                    Spacer()
                } else {
                    Text(tr("5 minutes ago"))
                    Spacer()
                    Text(tr("now"))
                }
            }
            .font(.caption2).foregroundStyle(.secondary)
            .frame(height: MenuBarMetrics.chartAxis)
            .padding(.bottom, MenuBarMetrics.spacing)
            appList
        }
        .padding(MenuBarMetrics.cardInset)
        .frame(height: MenuBarMetrics.activity)
        .panelSurface()
        .onChange(of: latest, initial: true) { rows = HeldApps.updated(rows, with: latest, limit: MenuBarMetrics.rowCount) }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            rows = HeldApps.updated([], with: latest, limit: MenuBarMetrics.rowCount)
        }
    }

    private var appList: some View {
        let shown = selection.map { model.applicationTraffic(between: $0.lowerBound, and: $0.upperBound, limit: MenuBarMetrics.rowCount) } ?? rows
        let peak = max(1, shown.map(\.total).max() ?? 0)
        return VStack(spacing: 0) {
            ForEach(0..<MenuBarMetrics.rowCount, id: \.self) { index in
                Group {
                    if index < shown.count {
                        MenuBarAppRow(traffic: shown[index], peak: peak)
                            .contentShape(Rectangle())
                            .contextMenu {
                                TemporaryAppAllowItem(model: model, app: shown[index].app)
                                TemporaryAppDenyItems(model: model, app: shown[index].app)
                            }
                            .help(tr("Right-click to allow or deny \(shown[index].app.name) for a while"))
                    } else { Color.clear }
                }
                .frame(height: MenuBarMetrics.activeRow)
            }
        }
        .overlay {
            if shown.isEmpty {
                Text(selection == nil ? tr("No activity in the last 5 minutes") : tr("No activity in the marked part")).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

private struct MenuBarRates: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            rate(model.liveOutRate, "arrow.up", Theme.outgoing)
            rate(model.liveInRate, "arrow.down", Theme.incoming)
            Spacer()
        }
        .font(.caption)
        .lineLimit(1)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(tr("Upload \(Formatting.rate(model.liveOutRate)), download \(Formatting.rate(model.liveInRate))"))
    }

    private func rate(_ value: Double, _ symbol: String, _ color: Color) -> some View {
        HStack(spacing: Theme.Spacing.xxs) {
            Image(systemName: symbol).foregroundStyle(color)
            Text(Formatting.rate(value)).tabularNumbers()
        }
    }
}

private struct MenuBarAppRow: View {
    let traffic: AppTraffic
    let peak: UInt64

    private let barWidth: CGFloat = 76

    var body: some View {
        HStack(spacing: Theme.Spacing.panel) {
            AppIconTile(app: traffic.app, size: 20)
            Text(traffic.app.name).font(.callout).lineLimit(1)
            Spacer(minLength: Theme.Spacing.row)
            VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
                Text(Formatting.bytes(traffic.total)).font(.caption).tabularNumbers().lineLimit(1)
                MeterBar(value: Double(traffic.bytesOut), second: Double(traffic.bytesIn), total: Double(peak),
                         color: Theme.outgoing, secondColor: Theme.incoming, height: 5)
                    .frame(width: barWidth)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(tr("\(traffic.app.name), \(Formatting.bytes(traffic.bytesOut)) up, \(Formatting.bytes(traffic.bytesIn)) down"))
    }
}

private struct MenuBarChart: View {
    let samples: [TrafficSample]
    @Binding var selection: ClosedRange<Date>?

    private static let barWidth: CGFloat = 7
    @State private var width: CGFloat = 0

    var body: some View {
        let peakOut = samples.map(\.bytesOut).max() ?? 0
        let peakIn = samples.map(\.bytesIn).max() ?? 0
        let scaleOut = Double(max(1, peakOut)), scaleIn = Double(max(1, peakIn))
        ZStack(alignment: .leading) {
            if let selection, let from = share(of: selection.lowerBound), let to = share(of: selection.upperBound) {
                Rectangle().fill(Theme.accent.opacity(0.18)).frame(width: max(0, to - from) * width).offset(x: from * width)
            }
            TimeBars(spans: spans { _ in (0, 1) }).fill(Color.primary.opacity(0.08))
            VStack(spacing: 0) {
                TimeBars(spans: spans { (0, height($0.bytesOut, of: scaleOut)) }).fill(Theme.barGradient(Theme.outgoing))
                TimeBars(spans: spans { (1 - height($0.bytesIn, of: scaleIn), 1) }).fill(Theme.barGradient(Theme.incoming, from: .top))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
        .contentShape(Rectangle())
        .gesture(DragGesture(minimumDistance: 0)
            .onChanged { drag in
                guard let start = date(at: drag.startLocation.x), let now = date(at: drag.location.x) else { return }
                if abs(drag.translation.width) >= 4 { selection = min(start, now)...max(start, now) }
            }
            .onEnded { drag in
                if abs(drag.translation.width) < 4 { selection = nil }
            })
        .overlay(alignment: .topLeading) { peakLabel(peakOut, color: Theme.outgoing) }
        .overlay(alignment: .bottomLeading) { peakLabel(peakIn, color: Theme.incoming) }
        .accessibilityLabel(tr("Traffic in the last 5 minutes, peak \(Formatting.bytes(peakOut)) up and \(Formatting.bytes(peakIn)) down in 10 seconds"))
    }

    private func height(_ bytes: UInt64, of peak: Double) -> Double { cbrt(Double(bytes) / peak) }

    private func spans(_ ends: (TrafficSample) -> (low: Double, high: Double)) -> [TimeBarPlot.Span] {
        let half = width > 0 ? Self.barWidth / width / 2 : 0
        return samples.enumerated().compactMap { at, sample in
            let (low, high) = ends(sample), middle = (Double(at) + 0.5) / Double(samples.count)
            return high > low ? TimeBarPlot.Span(from: middle - half, to: middle + half, low: low, high: high) : nil
        }
    }

    private var span: (start: Date, length: TimeInterval)? {
        guard let first = samples.first?.bucketStart, samples.count > 1 else { return nil }
        let step = samples[1].bucketStart.timeIntervalSince(first)
        return step > 0 ? (first, step * Double(samples.count)) : nil
    }

    private func share(of date: Date) -> Double? { span.map { min(max(date.timeIntervalSince($0.start) / $0.length, 0), 1) } }
    private func date(at x: CGFloat) -> Date? { width > 0 ? span.map { $0.start.addingTimeInterval(min(max(x / width, 0), 1) * $0.length) } : nil }

    private func peakLabel(_ bytes: UInt64, color: Color) -> some View {
        Text(Formatting.bytes(bytes))
            .font(.caption2.weight(.semibold)).tabularNumbers()
            .padding(.horizontal, Theme.Spacing.badgeX).padding(.vertical, Theme.Spacing.badgeY)
            .background(color.opacity(0.25), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
            .background(.background.opacity(0.8), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
    }
}
