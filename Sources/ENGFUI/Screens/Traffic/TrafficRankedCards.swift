import SwiftUI
import ENGFCore

struct TopApplicationsCard: View {
    let apps: [AppTraffic]
    let canFilter: Bool
    let onOpen: (AppTraffic) -> Void
    let onFilter: (AppTraffic) -> Void

    var body: some View {
        RankedCard(title: "Top Applications", symbol: "square.grid.2x2.fill", caption: "by data",
                   emptyText: "No application traffic in this range", isEmpty: apps.isEmpty) {
            let scale = Double(max(apps.lazy.map(\.total).max() ?? 1, 1))
            VStack(spacing: Theme.Spacing.xs) {
                ForEach(apps) { traffic in
                    MonitorLink(spoken: Self.spoken(traffic), subject: "application", inset: 5) { onOpen(traffic) } label: {
                        AppTrafficRow(traffic: traffic, scale: scale)
                    }
                    .contextMenu {
                        Button("Show in Network Monitor", systemImage: "waveform.path.ecg") { onOpen(traffic) }
                        if canFilter {
                            Button("Show Only This App", systemImage: "line.3.horizontal.decrease.circle") { onFilter(traffic) }
                        }
                        ViewScopeItems(app: traffic.app, countryCode: nil)
                    }
                }
            }
        }
    }

    private static func spoken(_ traffic: AppTraffic) -> String {
        let total = Formatting.bytes(traffic.total), received = Formatting.bytes(traffic.bytesIn), sent = Formatting.bytes(traffic.bytesOut)
        return "\(traffic.app.name), \(total) total, \(received) received, \(sent) sent"
    }
}

struct TopDestinationsCard: View {
    let destinations: [DestinationStat]
    let onOpen: (DestinationStat) -> Void

    var body: some View {
        RankedCard(title: "Top Destinations", symbol: "server.rack", caption: "by connections",
                   emptyText: "No destinations in this range", isEmpty: destinations.isEmpty) {
            VStack(spacing: 0) {
                ForEach(destinations) { stat in
                    if stat.id != destinations.first?.id { Divider() }
                    destination(stat)
                }
            }
        }
    }

    private func destination(_ stat: DestinationStat) -> some View {
        let hasCountry = stat.countryCode != "??"
        let connections = Formatting.count(stat.connections)
        let spoken = "\(stat.host), \(connections) connections, \(stat.denied ? "some denied" : "allowed")"
            + (hasCountry ? ", country \(stat.countryCode)" : "")
        return MonitorLink(spoken: spoken, subject: "destination", inset: 7) { onOpen(stat) } label: {
            HStack(spacing: Theme.Spacing.s) {
                RuleBadge(stat.denied ? .denied : .allowed, size: 14)
                Text(stat.host)
                    .font(.callout)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: Theme.Spacing.s)
                if hasCountry { CountryTag(stat.countryCode) }
                PanelCount(connections)
            }
        }
    }
}

struct CountriesCard: View {
    let countries: [CountryStat]
    let onOpen: (CountryStat) -> Void
    private static let listed = 8

    var body: some View {
        RankedCard(title: "Where You Connect", symbol: "globe.europe.africa.fill",
                   caption: countries.count == 1 ? "1 country" : "\(countries.count) countries",
                   emptyText: "No connections to other countries in this range", isEmpty: countries.isEmpty) {
            let scale = Double(max(countries.lazy.map(\.connections).max() ?? 1, 1))
            VStack(spacing: Theme.Spacing.xs) {
                ForEach(countries.prefix(Self.listed)) { stat in country(stat, scale: scale) }
                let rest = countries.count - Self.listed
                if rest > 0 {
                    Text("and \(rest) more")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private func country(_ stat: CountryStat, scale: Double) -> some View {
        let connections = Formatting.count(stat.connections), denied = Formatting.count(stat.denied)
        let spoken = "\(stat.country), \(connections) connections" + (stat.denied > 0 ? ", \(denied) denied" : "") + ", \(Formatting.bytes(stat.bytes))"
        return MonitorLink(spoken: spoken, subject: "country", inset: Theme.Spacing.xs) { onOpen(stat) } label: {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                HStack(spacing: Theme.Spacing.s) {
                    CountryTag(stat.countryCode)
                    Text(stat.country)
                        .font(.callout)
                        .lineLimit(1)
                    Spacer(minLength: Theme.Spacing.s)
                    if stat.denied > 0 {
                        Text("\(denied) denied")
                            .font(.caption)
                            .foregroundStyle(Theme.denied)
                            .tabularNumbers()
                    }
                    PanelCount(connections)
                }
                MeterBar(value: Double(stat.connections), total: scale)
            }
        }
        .contextMenu { ViewScopeItems(app: nil, countryCode: stat.countryCode, countryName: stat.country) }
    }
}

private struct RankedCard<Rows: View>: View {
    let title: String
    let symbol: String
    let caption: String
    let emptyText: String
    let isEmpty: Bool
    @ViewBuilder let rows: () -> Rows

    var body: some View {
        SectionCard(title, symbol: symbol) {
            PanelCaption(caption)
        } content: {
            if isEmpty { PanelEmpty(emptyText) } else { rows() }
        }
    }
}

private struct MonitorLink<Content: View>: View {
    let spoken: String
    let subject: String
    let inset: CGFloat
    let open: () -> Void
    @ViewBuilder let label: () -> Content

    var body: some View {
        Button(action: open) {
            label()
                .padding(.vertical, inset)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(spoken)
        .accessibilityHint("Shows this \(subject) in the Network Monitor")
    }
}

private struct AppTrafficRow: View {
    let traffic: AppTraffic
    let scale: Double

    private static let indent: CGFloat = 30

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: Theme.Spacing.s) {
                AppIconTile(app: traffic.app, size: 22)
                Text(traffic.app.name)
                    .font(.callout.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: Theme.Spacing.s)
                Text(Formatting.bytes(traffic.total))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .tabularNumbers()
            }
            Group {
                MeterBar(value: Double(traffic.bytesIn), second: Double(traffic.bytesOut), total: scale, color: Theme.incoming)
                HStack(spacing: Theme.Spacing.m) {
                    Label(Formatting.bytes(traffic.bytesIn), systemImage: "arrow.down")
                        .foregroundStyle(Theme.incoming)
                    Label(Formatting.bytes(traffic.bytesOut), systemImage: "arrow.up")
                        .foregroundStyle(Theme.outgoing)
                }
                .font(.caption)
                .labelStyle(.titleAndIcon)
                .tabularNumbers()
            }
            .padding(.leading, Self.indent)
        }
    }
}
