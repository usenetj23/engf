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
                plot
            }
        }
        .zIndex(1)
        .sheet(isPresented: $showsChart) { MonitorChartSheet(vm: vm, onSelect: select) }
    }

    @ViewBuilder private var plot: some View {
        if vm.chart.isEmpty {
            Text(tr("No traffic recorded in this range"))
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .frame(height: 64)
        } else {
            MonitorChartPlot(chart: vm.chart, onSelect: select, onOpen: { showsChart = true })
                .frame(height: 64)
                .zIndex(1)
            MonitorChartKey(chart: vm.chart)
        }
    }

    private func select(_ from: Date, _ to: Date) { model.monitorSpan = TimeSpan.interval(from: from, to: to) }

    @ViewBuilder private var rates: some View {
        RateLegend(title: tr("In"), rate: model.liveInRate, color: vm.chart.isSplit ? nil : Theme.incoming, symbol: "arrow.down")
        RateLegend(title: tr("Out"), rate: model.liveOutRate, color: vm.chart.isSplit ? nil : Theme.outgoing, symbol: "arrow.up")
    }

    @ViewBuilder private var periodControls: some View {
        MonitorPeriodControls()
        Button(tr("Open Chart"), systemImage: "arrow.up.left.and.arrow.down.right") { showsChart = true }
            .labelStyle(.iconOnly)
            .fixedSize()
            .disabled(vm.chart.isEmpty)
            .help(tr("Open Chart"))
    }
}
