import ENGFCore
import SwiftUI

@Observable
final class MapPointer {
    var location: CGPoint?
}

struct MapTooltip: View {
    struct Content {
        var title: String
        var subtitle: String?
        var lines: [String] = []
        var hint: String?
    }

    let content: Content
    let pointer: MapPointer
    let size: CGSize

    var body: some View {
        let point = pointer.location ?? .zero
        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            Text(content.title).font(.callout).fontWeight(.semibold)
            content.subtitle.map { Text($0).font(.caption).foregroundStyle(.secondary) }
            ForEach(content.lines, id: \.self) { line in Text(line).font(.caption.monospacedDigit()).foregroundStyle(.secondary) }
            if let hint = content.hint { Text(hint).font(.caption2).foregroundStyle(.tertiary).padding(.top, Theme.Spacing.xxs) }
        }
        .fixedSize()
        .chartTooltip()
        .offset(x: min(point.x + 14, max(size.width - 240, 0)), y: max(point.y - 64, 4))
    }
}

extension MapTooltip.Content {
    static func country(_ code: String, name: String, in aggregate: MapAggregate) -> Self {
        guard let stat = aggregate.stat(for: code) else { return Self(title: name, lines: ["No connections"]) }
        let cities = aggregate.cities(in: code).count
        return Self(title: stat.country, subtitle: cities > 0 ? "\(cities) \(cities == 1 ? "city" : "cities")" : nil,
                    lines: lines(connections: stat.connections, denied: stat.denied, apps: aggregate.countryApps[code], bytes: stat.bytes))
    }

    static func group(_ group: GlobeGroup, in aggregate: MapAggregate) -> Self {
        let place = group.leader
        guard group.isGroup else {
            return Self(title: place.placeName, subtitle: place.hasCity ? place.country : nil,
                        lines: lines(connections: group.connections, denied: group.denied, apps: aggregate.pinApps[place.id], bytes: group.bytes))
        }
        let names = group.pins.prefix(3).map(\.placeName).joined(separator: ", ")
        return Self(title: "\(group.pins.count) places", subtitle: group.pins.count > 3 ? "\(names) and \(group.pins.count - 3) more" : names,
                    lines: lines(connections: group.connections, denied: group.denied, apps: nil, bytes: group.bytes),
                    hint: group.isOneSpot ? nil : "Click to zoom in")
    }

    private static func lines(connections: Int, denied: Int, apps: Int?, bytes: UInt64) -> [String] {
        let allowed = "\(Formatting.count(connections - denied)) allowed"
        return [denied > 0 ? "\(allowed), \(Formatting.count(denied)) denied" : allowed]
            + (apps.map { ["\($0) \($0 == 1 ? "application" : "applications")"] } ?? []) + ["Data \(Formatting.bytes(bytes))"]
    }
}
