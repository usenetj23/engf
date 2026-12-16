import AppKit
import Charts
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
                .help(selection == nil ? "Drag over the chart to list the apps for that part" : "Click the chart to clear the marked part")
            HStack {
                if let selection {
                    Text("\(selection.lowerBound.formatted(date: .omitted, time: .standard)) to \(selection.upperBound.formatted(date: .omitted, time: .standard))")
                        .tabularNumbers()
                    Spacer()
                } else {
                    Text("5 minutes ago")
                    Spacer()
                    Text("now")
                }
            }
            .font(.caption2).foregroundStyle(.secondary)
            .frame(height: MenuBarMetrics.chartAxis)
            .padding(.bottom, MenuBarMetrics.spacing)
            appList
        }
        .padding(MenuBarMetrics.cardInset)
        .frame(height: MenuBarMetrics.activity)
        .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous))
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
                            .help("Right-click to allow or deny \(shown[index].app.name) for a while")
                    } else { Color.clear }
                }
                .frame(height: MenuBarMetrics.activeRow)
            }
        }
        .overlay {
            if shown.isEmpty {
                Text(selection == nil ? "No activity in the last 5 minutes" : "No activity in the marked part").font(.caption).foregroundStyle(.secondary)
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
        .accessibilityLabel("Upload \(Formatting.rate(model.liveOutRate)), download \(Formatting.rate(model.liveInRate))")
    }

    private func rate(_ value: Double, _ symbol: String, _ color: Color) -> some View {
        HStack(spacing: 2) {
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
        HStack(spacing: 10) {
            AppIconTile(app: traffic.app, size: 20)
            Text(traffic.app.name).font(.callout).lineLimit(1)
            Spacer(minLength: 6)
            VStack(alignment: .trailing, spacing: 2) {
                Text(Formatting.bytes(traffic.total)).font(.caption).tabularNumbers().lineLimit(1)
                HStack(spacing: 0) {
                    Theme.outgoing.frame(width: share(traffic.bytesOut))
                    Theme.incoming.frame(width: share(traffic.bytesIn))
                }
                .frame(width: barWidth, height: 4, alignment: .leading)
                .background(.fill.tertiary)
                .clipShape(Capsule())
                .accessibilityHidden(true)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(traffic.app.name), \(Formatting.bytes(traffic.bytesOut)) up, \(Formatting.bytes(traffic.bytesIn)) down")
    }

    private func share(_ bytes: UInt64) -> CGFloat { barWidth * CGFloat(bytes) / CGFloat(peak) }
}

private struct MenuBarChart: View {
    let samples: [TrafficSample]
    @Binding var selection: ClosedRange<Date>?

    private static let barWidth: CGFloat = 7

    var body: some View {
        let peakOut = samples.map(\.bytesOut).max() ?? 0
        let peakIn = samples.map(\.bytesIn).max() ?? 0
        let scaleOut = Double(max(1, peakOut)), scaleIn = Double(max(1, peakIn))
        Chart {
            if let selection {
                RectangleMark(xStart: .value("From", selection.lowerBound), xEnd: .value("To", selection.upperBound))
                    .foregroundStyle(Theme.accent.opacity(0.18))
            }
            ForEach(samples) { sample in
                BarMark(x: .value("Time", sample.bucketStart), yStart: .value("Track", -1), yEnd: .value("Track", 1), width: .fixed(Self.barWidth))
                    .foregroundStyle(Color.primary.opacity(0.08))
                    .accessibilityHidden(true)
                BarMark(x: .value("Time", sample.bucketStart), yStart: .value("Axis", 0), yEnd: .value("Upload", height(sample.bytesOut, of: scaleOut)), width: .fixed(Self.barWidth))
                    .foregroundStyle(Theme.outgoing)
                BarMark(x: .value("Time", sample.bucketStart), yStart: .value("Axis", 0), yEnd: .value("Download", -height(sample.bytesIn, of: scaleIn)), width: .fixed(Self.barWidth))
                    .foregroundStyle(Theme.incoming)
            }
        }
        .chartOverlay { proxy in
            GeometryReader { geometry in
                Rectangle().fill(.clear).contentShape(Rectangle())
                    .gesture(DragGesture(minimumDistance: 0)
                        .onChanged { drag in
                            guard let plot = proxy.plotFrame, let start = date(at: drag.startLocation.x - geometry[plot].origin.x, in: proxy),
                                  let now = date(at: drag.location.x - geometry[plot].origin.x, in: proxy) else { return }
                            if abs(drag.translation.width) >= 4 { selection = min(start, now)...max(start, now) }
                        }
                        .onEnded { drag in
                            if abs(drag.translation.width) < 4 { selection = nil }
                        })
            }
        }
        .chartYScale(domain: -1...1)
        .chartXAxis(.hidden)
        .chartYAxis(.hidden)
        .overlay(alignment: .topLeading) { peakLabel(peakOut, color: Theme.outgoing) }
        .overlay(alignment: .bottomLeading) { peakLabel(peakIn, color: Theme.incoming) }
        .accessibilityLabel("Traffic in the last 5 minutes, peak \(Formatting.bytes(peakOut)) up and \(Formatting.bytes(peakIn)) down in 10 seconds")
    }

    private func height(_ bytes: UInt64, of peak: Double) -> Double { cbrt(Double(bytes) / peak) }

    private func date(at x: CGFloat, in proxy: ChartProxy) -> Date? { proxy.value(atX: x, as: Date.self) }

    private func peakLabel(_ bytes: UInt64, color: Color) -> some View {
        Text(Formatting.bytes(bytes))
            .font(.caption2.weight(.semibold)).tabularNumbers()
            .padding(.horizontal, 5).padding(.vertical, 1)
            .background(color.opacity(0.25), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
            .background(.background.opacity(0.8), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
    }
}
