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
            Button(tr("Show in Network Monitor")) { model.showDeniedInMonitor() }
            Button(tr("Show Rules")) { model.navigate(to: .rules) }
            Button(tr("Show Blocklists")) { model.navigate(to: .blocklists) }
        case .allowed, .connections:
            Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor) }
            Button(tr("Show Rules")) { model.navigate(to: .rules) }
        case .traffic, .sent, .received, .rate, .gauges:
            Button(tr("Show Traffic")) { model.navigate(to: .traffic) }
            Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor) }
        case .rules:
            Button(tr("Show Rules")) { model.navigate(to: .rules) }
        case .dnsEncryption:
            Button(tr("Open Settings")) { model.openSettingsWindow() }
        }
        Divider()
        Button(tr("Edit Widgets…")) { model.isEditingWidgets = true }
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
            HStack(spacing: Theme.Spacing.s) {
                SymbolTile(symbol: content.symbol, color: content.tint, size: 28)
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
                gauge(model.liveOutRate, tr("Upload \(Formatting.rate(model.liveOutRate))"), "arrow.up", Theme.outgoing)
                gauge(model.liveInRate, tr("Download \(Formatting.rate(model.liveInRate))"), "arrow.down", Theme.incoming)
            }
            .frame(maxWidth: .infinity)
        case .traffic:
            HStack(spacing: Theme.Spacing.s) {
                let sent = content.parts.first ?? 0, received = content.parts.last ?? 0, total = max(1, sent + received)
                RingGauge(rings: [.init(share: sent / total, color: Theme.outgoing), .init(share: received / total, color: Theme.incoming)], lineWidth: 6) { EmptyView() }
                    .frame(width: 60)
                    .accessibilityHidden(true)
                Spacer(minLength: 0)
                VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
                    Text(content.title).font(.caption).foregroundStyle(.secondary)
                    amount(sent, "arrow.up", Theme.outgoing)
                    amount(received, "arrow.down", Theme.incoming)
                }
                .lineLimit(1).minimumScaleFactor(0.8)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel([content.title, content.value, content.detail ?? ""].joined(separator: ", "))
            }
        default:
            if content.series.isEmpty {
                VStack(spacing: Theme.Spacing.xs) {
                    Text(content.title).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    Text(content.value).font(.title2.weight(.semibold)).tabularNumbers().lineLimit(1).minimumScaleFactor(0.6)
                }
                .frame(maxWidth: .infinity)
            } else {
                VStack(spacing: Theme.Spacing.xs) {
                    HStack(spacing: Theme.Spacing.s) {
                        SymbolTile(symbol: content.symbol, color: content.tint, size: 28)
                        Spacer(minLength: 0)
                        figures
                    }
                    Sparkline(values: content.series, color: content.tint).equatable()
                }
                .padding(.vertical, Theme.Spacing.s)
            }
        }
    }

    private func amount(_ bytes: Double, _ symbol: String, _ color: Color) -> some View {
        HStack(spacing: 3) {
            Image(systemName: symbol).foregroundStyle(color)
            Text(Formatting.bytes(UInt64(bytes))).tabularNumbers()
        }
        .font(.caption.weight(.semibold))
    }

    private func gauge(_ rate: Double, _ label: String, _ symbol: String, _ color: Color) -> some View {
        let parts = Formatting.rateParts(rate)
        return VStack(spacing: Theme.Spacing.xxs) {
            RingGauge(rings: [.init(share: Double(MenuBarItemImage.meterLevel(rate)) / Double(MenuBarItemImage.barCount), color: color)], lineWidth: 6) {
                Text(parts.value).font(.callout.weight(.semibold)).tabularNumbers().lineLimit(1).minimumScaleFactor(0.6).padding(.horizontal, 11)
            }
            .frame(width: 56)
            HStack(spacing: Theme.Spacing.xxs) {
                Image(systemName: symbol).foregroundStyle(color)
                Text(parts.unit).foregroundStyle(.secondary)
            }
            .font(.caption2)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
    }
}
