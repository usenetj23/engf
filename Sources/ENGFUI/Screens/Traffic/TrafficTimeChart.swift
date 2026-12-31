import SwiftUI
import ENGFCore

struct TrafficChartCard: View {
    let data: TrafficChartData
    let title: String
    let spikes: [TrafficSpike]
    @Binding var measure: TrafficChartData.Measure
    let onOpen: (TrafficSpike) -> Void

    var body: some View {
        SectionCard(title, symbol: "chart.bar.fill") {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: Theme.Spacing.m) { legend; picker }
                picker
            }
        } content: {
            let plot = data.plot(marked: spikes.map(\.start))
            TimeBarChart(plot: plot, first: Theme.incoming, second: Theme.outgoing) { TrafficChartRuler(data: data, plot: plot) }
                .frame(height: 260)
                .zIndex(1)
                .accessibilityElement()
                .accessibilityLabel(tr("Traffic over time"))
                .accessibilityChartDescriptor(data)
            if !spikes.isEmpty { TrafficSpikeList(spikes: spikes, data: data, onOpen: onOpen) }
        }
    }

    private var legend: some View {
        let before = data.buckets.contains { $0.previous != nil } ? [(name: data.range.previousTitle.capitalizedFirst, color: Color.secondary, isLine: true)] : []
        return ForEach([(tr("Received"), Theme.incoming, false), (tr("Sent"), Theme.outgoing, false)] + before, id: \.name) { entry in
            ChartLegendItem(name: entry.name, color: entry.color, isLine: entry.isLine)
        }
    }

    private var picker: some View {
        Picker(tr("Chart values"), selection: $measure) {
            ForEach(TrafficChartData.Measure.allCases) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .fixedSize()
    }
}

private extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}
