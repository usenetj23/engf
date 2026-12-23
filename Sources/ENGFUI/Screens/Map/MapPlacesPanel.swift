import ENGFCore
import SwiftUI

struct MapPlacesPanel: View {
    let aggregate: MapAggregate, selection: MapSelection
    let selectedRows: [Connection]
    let fallbackName: String?
    let onSelect: (MapSelection) -> Void, onFocus: (String) -> Void

    private enum Row: Hashable {
        case country(String)
        case city(String)
    }

    var body: some View {
        let isEmpty = aggregate.countries.isEmpty
        VStack(spacing: 0) {
            if !isEmpty || selection.countryCode != nil {
                summary.padding(Theme.Spacing.l)
                Divider()
            }
            if isEmpty {
                ContentUnavailableView("No countries", systemImage: "globe.americas", description: Text("No connections match the current filters."))
            } else {
                places
            }
        }
    }


    private var places: some View {
        let cities = aggregate.cities(in: selection.countryCode)
        let busiestCity = cities.first?.connections ?? 1
        return List(selection: chosenRow) {
            if let country = aggregate.stat(for: selection.countryCode), !cities.isEmpty {
                Section("Cities in \(country.country)") {
                    ForEach(cities) { city in
                        PlaceRow(title: city.placeName, flag: nil, connections: city.connections, denied: city.denied,
                                 bytes: bytes(of: city), scale: busiestCity, isSelected: selection.cityID == city.id)
                            .tag(Row.city(city.id))
                    }
                }
            }
            Section("All countries") {
                ForEach(aggregate.countries) { country in
                    PlaceRow(title: country.country, flag: country.countryCode, connections: country.connections, denied: country.denied,
                             bytes: country.bytes, scale: aggregate.maxCountryConnections,
                             isSelected: selection.cityID == nil && selection.countryCode == country.countryCode)
                        .tag(Row.country(country.countryCode))
                        .contextMenu { MapPlaceItems(code: country.countryCode, name: country.country, onFocus: onFocus) }
                }
            }
        }
        .listStyle(.inset)
        .accessibilityLabel("Places")
    }

    private func bytes(of city: MapPin) -> UInt64 { aggregate.pinBytes[city.id] ?? 0 }

    private var chosenRow: Binding<Row?> {
        Binding {
            if let city = selection.cityID { return .city(city) }
            return selection.countryCode.map(Row.country)
        } set: { row in
            switch row {
            case .city(let id): onSelect(MapSelection(countryCode: aggregate.pin(id: id)?.countryCode ?? selection.countryCode, cityID: id))
            case .country(let code): onSelect(MapSelection(countryCode: code))
            case nil: onSelect(MapSelection())
            }
        }
    }


    @ViewBuilder private var summary: some View {
        if let code = selection.countryCode {
            selected(code)
        } else {
            ContentUnavailableView("Nothing selected", systemImage: "hand.tap", description: Text("Click a country or pin on the map, or choose one below."))
                .frame(maxWidth: .infinity)
        }
    }

    private func selected(_ code: String) -> some View {
        let country = aggregate.stat(for: code), city = aggregate.pin(id: selection.cityID)
        let name = country?.country ?? fallbackName ?? code
        return VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            if selection.cityID != nil {
                Button { onSelect(MapSelection(countryCode: code)) } label: { Label("All of \(name)", systemImage: "chevron.left").font(.caption) }
                    .buttonStyle(.link)
                    .help("Show every city in \(name)")
            }
            title(city?.placeName ?? name, country: city == nil ? nil : name, code: code)
            if let city {
                figures(connections: city.connections, denied: city.denied, bytes: bytes(of: city))
            } else if let country {
                figures(connections: country.connections, denied: country.denied, bytes: country.bytes)
            } else {
                let kind = selection.cityID == nil ? "country" : "city"
                Text("No connections to this \(kind) match the current filters.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func title(_ place: String, country: String?, code: String) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            PlaceGlyph(country: code, size: 22)
            VStack(alignment: .leading, spacing: 0) {
                Text(place).font(.title3.weight(.semibold)).lineLimit(2)
                country.map { Text($0).font(.caption).foregroundStyle(.secondary) }
            }
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder private func figures(connections: Int, denied: Int, bytes: UInt64) -> some View {
        HStack(spacing: Theme.Spacing.row) {
            CompactStat(symbol: "link", label: "Connections", value: Formatting.count(connections))
            CompactStat(symbol: "arrow.up.arrow.down", label: "Data", value: Formatting.bytes(bytes))
            CompactStat(symbol: "hand.raised.fill", label: "Denied", value: Formatting.count(denied),
                        color: denied == 0 ? .secondary : MapBarColor.denied)
        }
        VerdictBar(connections: connections, denied: denied)
        Text(reach).font(.caption).foregroundStyle(.secondary)
    }

    private var reach: String {
        func counted(_ n: Int, _ one: String, _ many: String) -> String { "\(n) \(n == 1 ? one : many)" }
        var apps = Set<String>(), servers = Set<String>(), cities = Set<String>()
        for row in selectedRows {
            apps.insert(row.app.id)
            servers.insert(row.endpoint.displayHost)
            if let place = row.endpoint.geo, place.hasCity { cities.insert(place.id) }
        }
        var words = [counted(apps.count, "application", "applications"), counted(servers.count, "server", "servers")]
        if selection.cityID == nil, !cities.isEmpty { words.append(counted(cities.count, "city", "cities")) }
        return words.joined(separator: ", ")
    }
}

private enum MapBarColor {
    static var allowed: Color { Color(nsColor: .systemGreen) }
    static var denied: Color { Color(nsColor: .systemRed) }
}

private struct VerdictBar: View {
    let connections, denied: Int

    var body: some View {
        let deniedShare = Double(min(denied, connections)) / Double(max(connections, 1))
        Capsule().fill(Color.primary.opacity(0.12))
            .overlay {
                GeometryReader { proxy in
                    let width = proxy.size.width
                    Capsule().fill(MapBarColor.allowed).frame(width: width * (1 - deniedShare))
                    if deniedShare > 0 {
                        Capsule().fill(MapBarColor.denied).frame(width: max(width * deniedShare, 6)).frame(maxWidth: .infinity, alignment: .trailing)
                    }
                }
            }
            .frame(height: 6)
            .accessibilityElement()
            .accessibilityLabel(Self.spoken(deniedShare))
    }

    private static func spoken(_ deniedShare: Double) -> String {
        let denied = Int((deniedShare * 100).rounded()), allowed = Int(((1 - deniedShare) * 100).rounded())
        return "\(allowed) percent allowed, \(denied) percent denied"
    }
}

private struct PlaceGlyph: View {
    @Environment(AppModel.self) private var model
    let country: String
    var size: CGFloat = 18

    var body: some View {
        ZStack {
            if CountryFlagImage.exists(country, in: model) {
                CountryFlagImage(code: country, width: size * 1.2)
            } else {
                Image(systemName: "globe").font(.system(size: size * 0.85)).foregroundStyle(.secondary)
            }
        }
        .frame(width: size * 1.35).accessibilityHidden(true)
    }
}

private struct PlaceRow: View {
    let title: String
    let flag: String?
    let connections, denied: Int
    let bytes: UInt64
    let scale: Int
    let isSelected: Bool

    var body: some View {
        let spoken = "\(title), \(Formatting.count(connections)) connections, \(Formatting.count(denied)) denied, \(Formatting.bytes(bytes))"
        HStack(spacing: Theme.Spacing.s) {
            glyph
            VStack(alignment: .leading, spacing: 3) { Text(title).lineLimit(1); shareBar }
            counts.layoutPriority(1)
        }
        .padding(.vertical, Theme.Spacing.xxs)
        .accessibilityElement(children: .combine).accessibilityLabel(spoken)
    }

    private var counts: some View {
        VStack(alignment: .trailing, spacing: Theme.Spacing.line) {
            Text(Formatting.count(connections)).monospacedDigit()
            Text(detail).font(.caption2.monospacedDigit()).foregroundStyle(.secondary).lineLimit(1)
        }
    }

    @ViewBuilder private var glyph: some View {
        if let flag {
            PlaceGlyph(country: flag)
        } else {
            Image(systemName: "mappin").font(.system(size: 12)).foregroundStyle(.secondary).frame(width: 18 * 1.35).accessibilityHidden(true)
        }
    }

    private var detail: String {
        denied == 0 ? Formatting.bytes(bytes) : "\(Formatting.count(denied)) denied, \(Formatting.bytes(bytes))"
    }

    private var fill: AnyShapeStyle {
        if isSelected { return AnyShapeStyle(.white) }
        return AnyShapeStyle(denied * 2 > connections ? MapBarColor.denied : Theme.accent)
    }

    private var shareBar: some View {
        let share = min(max(Double(connections) / Double(max(scale, 1)), 0.03), 1)
        return Capsule().fill(Color.primary.opacity(0.12))
            .overlay { GeometryReader { proxy in Capsule().fill(fill).frame(width: proxy.size.width * share) } }
            .frame(height: 3)
    }
}
