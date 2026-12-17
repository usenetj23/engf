import SwiftUI
import ENGFCore

struct MonitorTrafficStrip: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    @State private var showsChart = false

    var body: some View {
        Card(padding: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: Theme.Spacing.l) { rates; Spacer(); periodControls }
                    VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                        HStack(spacing: Theme.Spacing.l) { rates }
                        HStack(spacing: Theme.Spacing.l) { periodControls }
                    }
                }
                if !vm.chart.isEmpty {
                    MonitorChartPlot(chart: vm.chart, onSelect: select, onOpen: { showsChart = true })
                        .frame(height: 64)
                        .zIndex(1)
                    MonitorChartKey(chart: vm.chart)
                } else {
                    Text("No traffic recorded in this range")
                        .font(.caption).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity).frame(height: 64)
                }
            }
        }
        .zIndex(1)
        .sheet(isPresented: $showsChart) { MonitorChartSheet(vm: vm, onSelect: select) }
    }

    private func select(_ from: Date, _ to: Date) { model.monitorSpan = TimeSpan.interval(from: from, to: to) }

    @ViewBuilder private var rates: some View {
        RateLegend(title: "In", rate: model.liveInRate, color: vm.chart.isSplit ? nil : Theme.incoming, symbol: "arrow.down")
        RateLegend(title: "Out", rate: model.liveOutRate, color: vm.chart.isSplit ? nil : Theme.outgoing, symbol: "arrow.up")
    }

    @ViewBuilder private var periodControls: some View {
        MonitorPeriodControls()
        Button("Open Chart", systemImage: "arrow.up.left.and.arrow.down.right") { showsChart = true }
            .labelStyle(.iconOnly)
            .fixedSize()
            .disabled(vm.chart.isEmpty)
            .help("Open Chart")
    }
}

struct MonitorPeriodControls: View {
    @Environment(AppModel.self) private var model

    private var preset: Binding<TrafficRange?> {
        Binding(get: { model.monitorSpan == nil ? model.monitorRange : nil },
                set: { range in
                    if let range { model.monitorRange = range; model.monitorSpan = nil }
                    else { model.monitorSpan = TimeSpan.interval(from: Date().addingTimeInterval(-3600), to: Date()) }
                })
    }

    var body: some View {
        if model.monitorSpan != nil {
            TimeSpanButton(span: Binding(get: { model.monitorSpan ?? DateInterval() }, set: { model.monitorSpan = $0 }))
        }
        Button("From Now") { model.monitorSpan = TimeSpan.from(Date()) }
            .fixedSize()
            .help("Show only what happens from this moment on")
        let limit = model.viewScope.limit(of: model.monitorSpan == nil ? model.monitorRange : nil)
        Picker("Time range", selection: limit.map { .constant(TrafficRange?.some($0)) } ?? preset) {
            ForEach(TrafficRange.monitorRanges) { Text($0.label).help($0.title).tag(TrafficRange?.some($0)) }
            Text("Custom").tag(TrafficRange?.none)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .fixedSize()
        .disabled(limit != nil)
        .help(limit != nil ? model.viewScope.limitHelp : "")
        .accessibilityLabel("Time range")
    }
}

private struct RateLegend: View {
    let title: String, rate: Double, color: Color?, symbol: String
    var body: some View {
        HStack(spacing: Theme.Spacing.xs + 2) {
            if let color { Circle().fill(color).frame(width: 8, height: 8) }
            else { Image(systemName: symbol).font(.caption2).foregroundStyle(.secondary).frame(width: 8, height: 8) }
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(Formatting.rate(rate)).font(.callout.weight(.semibold)).tabularNumbers()
                .frame(minWidth: 72, alignment: .leading)
        }
        .lineLimit(1)
        .fixedSize()
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title == "In" ? "Incoming" : "Outgoing") \(Formatting.rate(rate))")
    }
}
