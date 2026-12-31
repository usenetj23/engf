import ENGFCore
import SwiftUI

struct SpikeBadge: View {
    let number: Int

    var body: some View {
        Text("\(number)")
            .font(.caption2.weight(.bold)).monospacedDigit()
            .foregroundStyle(Color(nsColor: .windowBackgroundColor))
            .frame(width: 17, height: 17)
            .background(Color.primary, in: Circle())
            .accessibilityLabel(tr("Spike \(number)"))
    }
}

struct TrafficSpikeList: View {
    let spikes: [TrafficSpike]
    let data: TrafficChartData
    let onOpen: (TrafficSpike) -> Void

    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 340), spacing: Theme.Spacing.m, alignment: .top)], alignment: .leading, spacing: Theme.Spacing.s) {
            ForEach(Array(spikes.enumerated()), id: \.element.id) { index, spike in
                Button { onOpen(spike) } label: { row(index + 1, spike) }
                    .buttonStyle(.plain)
                    .accessibilityHint(tr("Shows this time in the Network Monitor"))
            }
        }
    }

    private func row(_ number: Int, _ spike: TrafficSpike) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.s) {
            SpikeBadge(number: number)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    Text(data.bucket(at: spike.start).map(data.title(for:)) ?? "").font(.callout.weight(.medium))
                    Spacer(minLength: 0)
                    Text(Formatting.bytes(spike.bytes)).font(.callout)
                }
                .lineLimit(1)
                Text(Self.usual(spike.times)).font(.caption).foregroundStyle(.secondary)
                if !spike.apps.isEmpty {
                    HStack(spacing: Theme.Spacing.m) {
                        ForEach(spike.apps) { app in
                            HStack(spacing: Theme.Spacing.xs) {
                                AppIconTile(app: app.app, size: 14)
                                Text(app.app.name).lineLimit(1).truncationMode(.middle)
                                Text(share(app, of: spike)).foregroundStyle(.secondary).fixedSize()
                            }
                        }
                    }
                    .font(.caption)
                }
            }
        }
        .tabularNumbers()
        .padding(Theme.Spacing.s)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    static func usual(_ times: Double) -> String {
        times < 10 ? tr("\(times.formatted(.number.precision(.fractionLength(1)).locale(Localization.locale))) times the usual amount")
            : tr("\(Int(min(times, 1e9).rounded())) times the usual amount")
    }

    private func share(_ app: AppTraffic, of spike: TrafficSpike) -> String {
        (Double(app.total) / Double(max(spike.bytes, 1))).formatted(.percent.precision(.fractionLength(0)))
    }
}
