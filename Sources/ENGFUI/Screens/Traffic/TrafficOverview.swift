import ENGFCore
import SwiftUI

struct TrafficOverview: View {
    let report: TrafficReport
    let context: TrafficContext?
    let appID: String?
    let scope: String
    @State private var width: CGFloat = 1_000

    private static let gap = Theme.Spacing.m
    private static let gaugeWidth: CGFloat = 230

    var body: some View {
        Group {
            if context == nil {
                tiles(columns: width >= 760 ? 4 : 2)
            } else if width >= 720 {
                HStack(alignment: .top, spacing: Self.gap) {
                    gauge.frame(width: Self.gaugeWidth)
                    tiles(columns: 2)
                }
                .fixedSize(horizontal: false, vertical: true)
            } else {
                VStack(spacing: Self.gap) { gauge; tiles(columns: 2) }
            }
        }
        .frame(maxWidth: .infinity)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }

    private var gauge: some View {
        let peaks = TrafficChartData(range: report.range, samples: report.samples, measure: .rate)
        return TrafficRateGauge(appID: appID, peakReceived: peaks.peakReceived, peakSent: peaks.peakSent)
    }

    private func tiles(columns: Int) -> some View {
        let tiles = [
            tile("arrow.down", tr("Downloaded##traffic"), Theme.incoming, Formatting.bytes, \.bytesIn, \.bytesIn),
            tile("arrow.up", tr("Uploaded"), Theme.outgoing, Formatting.bytes, \.bytesOut, \.bytesOut),
            tile("link", tr("Connections"), Theme.accent, { Formatting.count(Int($0)) }, { UInt64(max(0, $0.connections)) }, { UInt64(max(0, $0.connections)) }),
            tile("hand.raised.fill", tr("Denied"), Theme.denied, { Formatting.count(Int($0)) }, { UInt64(max(0, $0.denied)) }, { UInt64(max(0, $0.denied)) }),
        ]
        return Grid(horizontalSpacing: Self.gap, verticalSpacing: Self.gap) {
            ForEach(Array(stride(from: 0, to: tiles.count, by: columns)), id: \.self) { start in
                GridRow { ForEach(start..<min(start + columns, tiles.count), id: \.self) { tiles[$0] } }
            }
        }
    }

    private func tile(_ symbol: String, _ label: String, _ color: Color, _ format: (UInt64) -> String,
                      _ total: (TrafficTotals) -> UInt64, _ sample: (TrafficSample) -> UInt64) -> StatTile {
        let now = total(report.totals)
        return StatTile(symbol: symbol, label: label, value: format(now), color: color,
                        trend: context?.previous.map { StatTrend(Double(now), before: Double(total($0.totals)), period: report.range.previousTitle) },
                        caption: scope, values: context == nil ? [] : report.samples.map { Double(sample($0)) })
    }
}

private struct TrafficRateGauge: View {
    @Environment(AppModel.self) private var model
    let appID: String?
    let peakReceived: Double
    let peakSent: Double

    var body: some View {
        Card(padding: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                HStack(spacing: Theme.Spacing.s) {
                    SymbolTile(symbol: "speedometer")
                    Text(tr("Right Now")).font(.callout.weight(.medium)).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                if let appID { one(model.appRates[appID] ?? 0) } else { both(model.liveInRate, model.liveOutRate) }
                Spacer(minLength: 0)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
    }

    private func both(_ received: Double, _ sent: Double) -> some View {
        VStack(spacing: Theme.Spacing.xs) {
            RingGauge(rings: [.init(share: received / max(peakReceived, 1), color: Theme.incoming), .init(share: sent / max(peakSent, 1), color: Theme.outgoing)]) {
                VStack(spacing: Theme.Spacing.xxs) {
                    rate("arrow.down", received, Theme.incoming, .title3.weight(.semibold))
                    rate("arrow.up", sent, Theme.outgoing, .callout.weight(.medium))
                }
            }
            .frame(maxWidth: 190)
            HStack(spacing: Theme.Spacing.m) {
                peak(peakReceived, Theme.incoming)
                peak(peakSent, Theme.outgoing)
            }
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(tr("Speed right now"))
        .accessibilityValue(tr("\(Formatting.rate(received)) down, peak \(Formatting.rate(peakReceived)), \(Formatting.rate(sent)) up, peak \(Formatting.rate(peakSent))"))
    }

    private func one(_ now: Double) -> some View {
        VStack(spacing: Theme.Spacing.xs) {
            RingGauge(rings: [.init(share: now / max(peakReceived + peakSent, 1), color: Theme.accent)]) {
                Text(Formatting.rate(now)).font(.title3.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.6).tabularNumbers().padding(.horizontal, 20)
            }
            .frame(maxWidth: 170)
            Text(tr("Sent and received")).font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }

    private func rate(_ symbol: String, _ value: Double, _ color: Color, _ font: Font) -> some View {
        HStack(spacing: Theme.Spacing.xs) {
            Image(systemName: symbol).font(.caption.weight(.bold)).foregroundStyle(color)
            Text(Formatting.rate(value)).font(font).lineLimit(1).minimumScaleFactor(0.6).tabularNumbers()
        }
        .frame(maxWidth: 104)
    }

    private func peak(_ value: Double, _ color: Color) -> some View {
        HStack(spacing: Theme.Spacing.xs) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text(tr("Peak \(Formatting.rate(value))")).font(.caption).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.7).tabularNumbers()
        }
    }
}
