import Charts
import SwiftUI
import ENGFCore

struct MenuBarWidgetGrid: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        MenuBarWidgetColumns(layout: model.settings.menuBarWidgets) { widget in
            let content = model.figureContent(widget.figure)
            Button { content.open() } label: { MenuBarWidgetFace(widget: widget, content: content) }
                .buttonStyle(.plain)
                .help(content.help)
                .contextMenu { MenuBarWidgetMenu(figure: widget.figure) }
        }
    }
}

struct MenuBarWidgetColumns<Cell: View>: View {
    let layout: MenuBarWidgetLayout
    @ViewBuilder let cell: (MenuBarWidget) -> Cell

    var body: some View {
        HStack(alignment: .top, spacing: MenuBarMetrics.spacing) {
            ForEach(Array(layout.columns.enumerated()), id: \.offset) { _, widgets in
                VStack(spacing: MenuBarMetrics.spacing) {
                    ForEach(widgets) { cell($0) }
                }
                .frame(maxWidth: .infinity, alignment: .top)
            }
        }
    }
}

private struct MenuBarWidgetMenu: View {
    @Environment(AppModel.self) private var model
    let figure: MenuBarFigure

    var body: some View {
        switch figure {
        case .denied:
            Button("Show in Network Monitor") { model.showDeniedInMonitor() }
            Button("Show Rules") { model.navigate(to: .rules) }
            Button("Show Blocklists") { model.navigate(to: .blocklists) }
        case .allowed, .connections:
            Button("Show in Network Monitor") { model.navigate(to: .networkMonitor) }
            Button("Show Rules") { model.navigate(to: .rules) }
        case .traffic, .sent, .received, .rate, .gauges:
            Button("Show Traffic") { model.navigate(to: .traffic) }
            Button("Show in Network Monitor") { model.navigate(to: .networkMonitor) }
        case .rules:
            Button("Show Rules") { model.navigate(to: .rules) }
        case .dnsEncryption:
            Button("Open Settings") { model.openSettingsWindow() }
        }
        Divider()
        Button("Edit Widgets…") { model.isEditingWidgets = true }
            .disabled(model.isSettingsLocked)
    }
}

struct MenuBarWidgetFace: View {
    @Environment(AppModel.self) private var model
    let widget: MenuBarWidget
    let content: MenuBarFigureContent

    var body: some View {
        if widget.size == .large {
            large.panelBackground(height: MenuBarMetrics.tiles)
        } else {
            HStack(spacing: 8) {
                symbolTile(content.symbol, color: content.tint)
                Spacer(minLength: 0)
                figures
            }
            .panelBackground(height: MenuBarMetrics.tile)
        }
    }

    private var figures: some View {
        VStack(alignment: .trailing, spacing: 0) {
            if let detail = content.detail {
                Text(content.value).font(.caption.weight(.semibold))
                Text(detail).font(.caption.weight(.semibold))
            } else {
                Text(content.title).font(.caption).foregroundStyle(.secondary)
                Text(content.value).font(widget.size == .large ? .title3.weight(.semibold) : .caption.weight(.semibold))
            }
        }
        .tabularNumbers().lineLimit(1).minimumScaleFactor(0.8)
    }

    @ViewBuilder private var large: some View {
        switch widget.figure {
        case .gauges:
            HStack(spacing: Theme.Spacing.m) {
                gauge(model.liveOutRate, "Upload", "arrow.up", Theme.outgoing)
                gauge(model.liveInRate, "Download", "arrow.down", Theme.incoming)
            }
            .frame(maxWidth: .infinity)
        case .traffic:
            HStack(spacing: 8) {
                TrafficRing(sent: content.parts.first ?? 0, received: content.parts.last ?? 0)
                Spacer(minLength: 0)
                figures
            }
        default:
            if content.series.isEmpty {
                VStack(spacing: 4) {
                    Text(content.title).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    Text(content.value).font(.title2.weight(.semibold)).tabularNumbers().lineLimit(1).minimumScaleFactor(0.6)
                }
                .frame(maxWidth: .infinity)
            } else {
                VStack(spacing: 4) {
                    HStack(spacing: 8) {
                        symbolTile(content.symbol, color: content.tint)
                        Spacer(minLength: 0)
                        figures
                    }
                    SmallBars(values: content.series, color: content.tint)
                }
                .padding(.vertical, 8)
            }
        }
    }

    private func gauge(_ rate: Double, _ name: String, _ symbol: String, _ color: Color) -> some View {
        let parts = Formatting.rateParts(rate)
        return VStack(spacing: 2) {
            Gauge(value: Double(MenuBarItemImage.meterLevel(rate)), in: 0...Double(MenuBarItemImage.barCount)) {
                Text(name)
            } currentValueLabel: {
                Text(parts.value).tabularNumbers()
            }
            .gaugeStyle(.accessoryCircularCapacity)
            .tint(color)
            HStack(spacing: 2) {
                Image(systemName: symbol).foregroundStyle(color)
                Text(parts.unit).foregroundStyle(.secondary)
            }
            .font(.caption2)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(name) \(Formatting.rate(rate))")
    }
}

private struct TrafficRing: View {
    let sent: Double
    let received: Double

    var body: some View {
        Chart {
            if sent + received > 0 {
                SectorMark(angle: .value("Sent", sent), innerRadius: .ratio(0.72), angularInset: 1).foregroundStyle(Theme.outgoing)
                SectorMark(angle: .value("Received", received), innerRadius: .ratio(0.72), angularInset: 1).foregroundStyle(Theme.incoming)
            } else {
                SectorMark(angle: .value("None", 1), innerRadius: .ratio(0.72)).foregroundStyle(Color.primary.opacity(0.12))
            }
        }
        .frame(width: 52, height: 52)
        .accessibilityHidden(true)
    }
}

private struct SmallBars: View {
    let values: [Double]
    let color: Color

    var body: some View {
        let peak = max(1, values.max() ?? 0)
        Chart(Array(values.enumerated()), id: \.offset) { index, value in
            BarMark(x: .value("Time", index), yStart: .value("Base", 0), yEnd: .value("Amount", value / peak), width: .fixed(3))
                .foregroundStyle(color)
        }
        .chartXScale(domain: -1...values.count)
        .chartYScale(domain: 0...1)
        .chartXAxis(.hidden).chartYAxis(.hidden)
        .accessibilityHidden(true)
    }
}
