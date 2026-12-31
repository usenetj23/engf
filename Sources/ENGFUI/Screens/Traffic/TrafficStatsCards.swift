import SwiftUI
import ENGFCore

struct TopTransferCards: View {
    let apps: [AppTraffic]
    let onOpen: (AppTraffic) -> Void

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: Theme.Spacing.l) { download.frame(minWidth: 300); upload.frame(minWidth: 300) }.cardsOfOneHeight()
            VStack(spacing: Theme.Spacing.l) { download; upload }
        }
    }

    private var download: some View { card(tr("Top Download"), "arrow.down", color: Theme.incoming) { $0.bytesIn } }
    private var upload: some View { card(tr("Top Upload"), "arrow.up", color: Theme.outgoing) { $0.bytesOut } }

    private func card(_ title: String, _ symbol: String, color: Color, _ value: @escaping (AppTraffic) -> UInt64) -> some View {
        let top = apps.filter { value($0) > 0 }.sorted { (value($1), $0.app.name) < (value($0), $1.app.name) }.prefix(7)
        return SectionCard(title, symbol: symbol) {
            EmptyView()
        } content: {
            if top.isEmpty {
                PanelEmpty(tr("No traffic in this range"))
            } else {
                let peak = Double(max(top.map(value).max() ?? 1, 1))
                VStack(spacing: Theme.Spacing.s) {
                    ForEach(Array(top)) { item in
                        Button { onOpen(item) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                AppIconTile(app: item.app, size: 20)
                                Text(item.app.name).lineLimit(1).truncationMode(.middle).frame(width: 140, alignment: .leading)
                                MeterBar(value: Double(value(item)), total: peak, color: color)
                                Text(Formatting.bytes(value(item))).foregroundStyle(.secondary).tabularNumbers()
                                    .frame(width: 74, alignment: .trailing)
                            }
                            .font(.callout)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }
}

struct VerdictChartCard: View {
    let data: TrafficChartData

    var body: some View {
        let denied = data.buckets.reduce(0) { $0 + $1.sample.denied }, all = data.buckets.reduce(0) { $0 + $1.sample.connections }
        SectionCard(tr("Allowed and Blocked Connections"), symbol: "checkmark.shield.fill") {
            HStack(spacing: Theme.Spacing.m) {
                ChartLegendItem(name: tr("Allowed \(max(0, all - denied))"), color: Theme.allowed)
                ChartLegendItem(name: tr("Blocked \(denied)"), color: Theme.denied)
            }
        } content: {
            let plot = data.verdictPlot
            TimeBarChart(plot: plot, first: Theme.allowed, second: Theme.denied) { TrafficChartRuler(data: data, plot: plot) }
                .frame(height: 180)
                .zIndex(1)
                .accessibilityElement()
                .accessibilityLabel(tr("Allowed and blocked connections over time"))
                .accessibilityChartDescriptor(TimeBarChartDescriptor(
                    title: tr("Allowed and blocked connections"), summary: tr("\(max(0, all - denied)) allowed and \(denied) blocked"),
                    axis: tr("Connections"), names: (tr("Allowed"), tr("Blocked")),
                    points: data.buckets.map { .init(label: data.accessibilityLabel(for: $0), first: $0.allowed, second: $0.connections - $0.allowed) },
                    format: { Formatting.count(Int(max(0, $0))) }))
        }
    }
}

struct BrowserSitesCard: View {
    let browsers: [BrowserSites]
    let onOpen: (String) -> Void
    @State private var chosen: String?

    private var browser: BrowserSites? { browsers.first { $0.id == chosen } ?? browsers.first }

    var body: some View {
        SectionCard(tr("Sites by Browser"), symbol: "safari.fill") {
            if browsers.count > 1 {
                Picker(tr("Browser"), selection: Binding(get: { browser?.id ?? "" }, set: { chosen = $0 })) {
                    ForEach(browsers) { Text($0.app.name).tag($0.id) }
                }
                .labelsHidden()
                .fixedSize()
            } else if let browser {
                Text(browser.app.name).font(.caption).foregroundStyle(.secondary)
            }
        } content: {
            if let browser {
                let peak = Double(max(browser.sites.first?.connections ?? 1, 1))
                VStack(spacing: Theme.Spacing.s) {
                    ForEach(browser.sites.prefix(15)) { site in
                        Button { onOpen(site.domain) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                Text(site.domain).lineLimit(1).truncationMode(.middle).frame(width: 220, alignment: .leading)
                                    .help(site.domain)
                                MeterBar(value: Double(site.connections), total: peak)
                                Text(tr("\(site.connections) connections"))
                                    .foregroundStyle(.secondary).tabularNumbers().frame(width: 130, alignment: .trailing)
                                Text(Formatting.bytes(site.bytes)).foregroundStyle(.secondary).tabularNumbers()
                                    .frame(width: 74, alignment: .trailing)
                            }
                            .font(.callout)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    if browser.unnamedConnections > 0 {
                        LabeledContent(tr("Addresses without a known name"),
                                       value: Formatting.count(browser.unnamedConnections))
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            } else {
                PanelEmpty(tr("No browser connections in this range"))
            }
        }
    }
}

struct PortTraffic: Identifiable, Equatable {
    var port: UInt16
    var transport: String
    var connections: Int
    var bytes: UInt64
    var id: String { "\(port)/\(transport)" }

    static func summarize(_ sums: ConnectionSums) -> [PortTraffic] {
        sums.by(.port).map {
            PortTraffic(port: $0.sample.servicePort, transport: $0.sample.endpoint.transport.title, connections: $0.connections, bytes: $0.bytes)
        }
        .sorted { ($0.bytes, $1.port) > ($1.bytes, $0.port) }
    }
}

struct PortTrafficCard: View {
    let ports: [PortTraffic]
    let onOpen: (String) -> Void

    var body: some View {
        SectionCard(tr("Traffic by Port"), symbol: "point.3.connected.trianglepath.dotted") {
            EmptyView()
        } content: {
            let top = Array(ports.prefix(12))
            if top.isEmpty {
                PanelEmpty(tr("No traffic in this range"))
            } else {
                let peak = Double(max(top.first?.bytes ?? 1, 1))
                VStack(spacing: Theme.Spacing.s) {
                    ForEach(top) { entry in
                        Button { onOpen(String(entry.port)) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                Text(PortServices.display(entry.port, transport: entry.transport))
                                    .lineLimit(1).frame(width: 200, alignment: .leading)
                                MeterBar(value: Double(entry.bytes), total: peak)
                                Text(tr("\(entry.connections) connections"))
                                    .foregroundStyle(.secondary).tabularNumbers().frame(width: 130, alignment: .trailing)
                                Text(Formatting.bytes(entry.bytes)).foregroundStyle(.secondary).tabularNumbers()
                                    .frame(width: 74, alignment: .trailing)
                            }
                            .font(.callout)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }
}
