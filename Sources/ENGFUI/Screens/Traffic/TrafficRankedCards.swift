import SwiftUI
import ENGFCore

struct TopApplicationsCard: View {
    let apps: [AppTraffic]
    let canFilter: Bool
    let onOpen: (AppTraffic) -> Void
    let onFilter: (AppTraffic) -> Void

    var body: some View {
        RankedCard(title: tr("Top Applications"), symbol: "square.grid.2x2.fill", caption: tr("by data"),
                   emptyText: tr("No application traffic in this range"), isEmpty: apps.isEmpty) {
            let scale = Double(max(apps.lazy.map(\.total).max() ?? 1, 1))
            VStack(spacing: Theme.Spacing.xs) {
                ForEach(apps) { traffic in
                    MonitorLink(spoken: Self.spoken(traffic), hint: tr("Shows this application in the Network Monitor"), inset: 5) { onOpen(traffic) } label: {
                        AppTrafficRow(traffic: traffic, scale: scale)
                    }
                    .contextMenu {
                        Button(tr("Show in Network Monitor"), systemImage: "waveform.path.ecg") { onOpen(traffic) }
                        if canFilter {
                            Button(tr("Show Only This App"), systemImage: "line.3.horizontal.decrease.circle") { onFilter(traffic) }
                        }
                        ViewScopeItems(app: traffic.app, countryCode: nil)
                    }
                }
            }
        }
    }

    private static func spoken(_ traffic: AppTraffic) -> String {
        let total = Formatting.bytes(traffic.total), received = Formatting.bytes(traffic.bytesIn), sent = Formatting.bytes(traffic.bytesOut)
        return tr("\(traffic.app.name), \(total) total, \(received) received, \(sent) sent")
    }
}

struct TopDestinationsCard: View {
    let destinations: [DestinationStat]
    let onOpen: (DestinationStat) -> Void

    var body: some View {
        RankedCard(title: tr("Top Destinations"), symbol: "server.rack", caption: tr("by connections"),
                   emptyText: tr("No destinations in this range"), isEmpty: destinations.isEmpty) {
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
        let spoken = [stat.host, tr("\(stat.connections) connections"), stat.denied ? tr("some denied") : tr("allowed"),
                      hasCountry ? tr("country \(stat.countryCode)") : nil].compactMap { $0 }.joined(separator: ", ")
        return MonitorLink(spoken: spoken, hint: tr("Shows this destination in the Network Monitor"), inset: 7) { onOpen(stat) } label: {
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
        RankedCard(title: tr("Where You Connect"), symbol: "globe.europe.africa.fill",
                   caption: tr("\(countries.count) countries"),
                   emptyText: tr("No connections to other countries in this range"), isEmpty: countries.isEmpty) {
            let scale = Double(max(countries.lazy.map(\.connections).max() ?? 1, 1))
            VStack(spacing: Theme.Spacing.xs) {
                ForEach(countries.prefix(Self.listed)) { stat in country(stat, scale: scale) }
                let rest = countries.count - Self.listed
                if rest > 0 {
                    Text(tr("and \(rest) more"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private func country(_ stat: CountryStat, scale: Double) -> some View {
        let connections = Formatting.count(stat.connections)
        let spoken = [stat.countryTitle, tr("\(stat.connections) connections"), stat.denied > 0 ? tr("\(stat.denied) denied") : nil, Formatting.bytes(stat.bytes)]
            .compactMap { $0 }.joined(separator: ", ")
        return MonitorLink(spoken: spoken, hint: tr("Shows this country in the Network Monitor"), inset: Theme.Spacing.xs) { onOpen(stat) } label: {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                HStack(spacing: Theme.Spacing.s) {
                    CountryTag(stat.countryCode)
                    Text(stat.countryTitle)
                        .font(.callout)
                        .lineLimit(1)
                    Spacer(minLength: Theme.Spacing.s)
                    if stat.denied > 0 {
                        Text(tr("\(stat.denied) denied"))
                            .font(.caption)
                            .foregroundStyle(Theme.denied)
                            .tabularNumbers()
                    }
                    PanelCount(connections)
                }
                MeterBar(value: Double(stat.connections), total: scale)
            }
        }
        .contextMenu { ViewScopeItems(app: nil, countryCode: stat.countryCode, countryName: stat.countryTitle) }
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
    let hint: String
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
        .accessibilityHint(hint)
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
