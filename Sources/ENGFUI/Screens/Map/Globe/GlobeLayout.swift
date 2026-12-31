import AppKit
import ENGFCore
import SwiftUI

struct GlobeGroup: Identifiable, Equatable {
    let pins: [MapPin]
    let connections, denied: Int
    let bytes: UInt64
    let hasTraffic: Bool

    var leader: MapPin { pins[0] }
    var id: String { pins.count == 1 ? leader.id : "group:\(leader.id)" }
    var isGroup: Bool { pins.count > 1 }
    var isDenied: Bool { denied >= connections }
    var at: GeoPoint { GeoPoint(longitude: leader.longitude, latitude: leader.latitude) }
    var places: [GeoPoint] { pins.map { GeoPoint(longitude: $0.longitude, latitude: $0.latitude) } }
    var isOneSpot: Bool { pins.allSatisfy { $0.longitude == leader.longitude && $0.latitude == leader.latitude } }
    var title: String {
        let name = leader.hasCity ? leader.city : leader.countryTitle
        return isGroup ? "\(name) +\(pins.count - 1)" : name
    }

    func belongs(to selection: MapSelection) -> Bool {
        if let city = selection.cityID { return pins.contains { $0.id == city } }
        return selection.countryCode.map { code in pins.contains { $0.countryCode == code } } ?? false
    }
}

enum GlobeTarget: Equatable {
    case marker(GlobeGroup.ID, country: String)
    case country(String)

    var countryCode: String {
        switch self { case .marker(_, let country), .country(let country): country }
    }
}

final class GlobeLayout {
    private struct Key: Equatable {
        var aggregate: MapAggregate
        var reach: Double
        var isFlat: Bool
    }

    private static let reach = 22.0
    private var key: Key?
    private var groups: [GlobeGroup] = []

    func groups(_ aggregate: MapAggregate, pointsPerDegree: Double, isFlat: Bool) -> [GlobeGroup] {
        let new = Key(aggregate: aggregate, reach: Self.reach / max(pointsPerDegree, 1e-6), isFlat: isFlat)
        guard new != key else { return groups }
        key = new
        let pins = aggregate.pins.filter { HomeLocation.isValid(GeoPoint(longitude: $0.longitude, latitude: $0.latitude)) }
        let leaders = GlobeMesh.markers(pins.map { GeoPoint(longitude: $0.longitude, latitude: $0.latitude) }, reach: new.reach, isFlat: isFlat)
        var members: [Int: [MapPin]] = [:]
        for (pin, leader) in zip(pins, leaders) { members[leader, default: []].append(pin) }
        groups = members.values.map { pins in
            GlobeGroup(pins: pins, connections: pins.reduce(0) { $0 + $1.connections }, denied: pins.reduce(0) { $0 + $1.denied },
                       bytes: pins.reduce(0) { $0 &+ (aggregate.pinBytes[$1.id] ?? 0) }, hasTraffic: pins.contains { aggregate.active.contains($0.id) })
        }
        .sorted { ($1.connections, $0.id) < ($0.connections, $1.id) }
        return groups
    }
}

struct GlobeLook {
    let palette: GlobePalette
    let allowed, denied, home: SIMD4<Float>
    let allowedLine, deniedLine: SIMD4<Float>
    private let fill: Float

    static let dark = GlobeLook(palette: .dark, allowed: [0.25, 0.78, 1, 1], denied: [1, 0.33, 0.36, 1], home: [1, 0.80, 0.25, 1],
                                allowedLine: [0.62, 0.96, 1, 1], deniedLine: [1, 0.50, 0.48, 1], fill: 0.16)
    static let light = GlobeLook(palette: .light, allowed: [0, 0.45, 0.95, 1], denied: [0.88, 0.12, 0.18, 1], home: [0.95, 0.55, 0, 1],
                                 allowedLine: [0, 0.24, 0.72, 1], deniedLine: [0.78, 0.04, 0.12, 1], fill: 0.26)

    static func color(_ c: SIMD4<Float>) -> Color { Color(.sRGB, red: Double(c.x), green: Double(c.y), blue: Double(c.z), opacity: Double(c.w)) }

    static func radius(_ group: GlobeGroup, most: Int) -> Float {
        2.6 + 7 * (Float(group.connections) / Float(max(most, 1))).squareRoot()
    }

    func scene(_ aggregate: MapAggregate, groups: [GlobeGroup], home: GeoPoint?, showLines: Bool, selection: MapSelection,
               hovered: GlobeTarget?, moves: Bool) -> GlobeScene {
        var scene = GlobeScene()
        let hasSelection = selection.countryCode != nil
        let most = Float(max(aggregate.maxCountryConnections, 1))
        for country in aggregate.countries {
            let isFaded = hasSelection && country.countryCode != selection.countryCode
            let share = (fill + 0.46 * (Float(country.connections) / most).squareRoot()) * (isFaded ? 0.35 : 1)
            let colour = country.denied >= country.connections ? denied : allowed
            scene.fills[country.countryCode] = GlobeFill(color: palette.land * (1 - share) + colour * share)
        }
        if let code = selection.countryCode {
            let own = scene.fills[code]?.color ?? palette.land
            let colour = aggregate.stat(for: code).map { $0.denied >= $0.connections ? denied : allowed } ?? allowed
            scene.fills[code] = GlobeFill(color: own * 0.75 + colour * 0.25, outline: SIMD3(colour.x, colour.y, colour.z))
        }
        if case .country(let code) = hovered, code != selection.countryCode {
            let own = scene.fills[code]?.color ?? palette.land
            scene.fills[code] = GlobeFill(color: own * 0.88 + palette.line * 0.12, outline: SIMD3(palette.line.x, palette.line.y, palette.line.z))
        }
        let mostBytes = Double(max(groups.map(\.bytes).max() ?? 1, 1)), busiest = groups.first?.connections ?? 1
        let order = groups.reversed().filter { !$0.belongs(to: selection) } + groups.reversed().filter { $0.belongs(to: selection) }
        for group in order {
            let isFaded = hasSelection && !group.belongs(to: selection)
            let share = Float((Double(group.bytes) / mostBytes).squareRoot())
            if showLines, let home {
                var line = group.isDenied ? deniedLine : allowedLine
                line.w = (group.isDenied ? 0.9 : 0.85 + 0.15 * share) * (isFaded ? 0.12 : 1)
                let traffic = moves && group.hasTraffic && !group.isDenied && !isFaded ? Self.phase(group.leader.id) : nil
                scene.arcs.append(GlobeArc(from: home, to: group.at, color: line, width: 1.8 + 3 * share, traffic: traffic, isDashed: group.isDenied))
            }
        }
        for group in groups.filter({ !$0.belongs(to: selection) }) + groups.filter({ $0.belongs(to: selection) }) {
            let isFaded = hasSelection && !group.belongs(to: selection)
            let isHovered = hovered == .marker(group.id, country: group.leader.countryCode)
            var dot = group.isDenied ? denied : allowed
            dot.w = isFaded ? 0.3 : 1
            scene.spots.append(GlobeSpot(at: group.at, radius: Self.radius(group, most: busiest) + (isHovered ? 2 : 0), color: dot))
        }
        if let home { scene.spots.append(GlobeSpot(at: home, radius: 5.5, color: self.home, pulses: moves)) }
        return scene
    }

    private static func phase(_ id: String) -> Float {
        let sum = id.unicodeScalars.reduce(UInt32(7)) { $0 &* 31 &+ $1.value }
        return Float(sum % 97) / 100 + 0.01
    }
}

struct GlobeLabels: View {
    let stage: GlobeStage
    let groups: [GlobeGroup]
    let home: GeoPoint?
    let selection: MapSelection

    @State private var sizes = GlobeLabelSizes()
    static var groundPadding: CGFloat { 4 }

    struct Label: Identifiable, Equatable {
        var id: String
        var text: String
        var isBold: Bool
        var rect: CGRect
    }

    var body: some View {
        let camera = stage.camera
        GeometryReader { proxy in
            ZStack(alignment: .topLeading) {
                ForEach(Self.labels(camera: camera, size: proxy.size, groups: groups, home: home, selection: selection, measure: sizes.size(of:isBold:))) { label in
                    Text(label.text).font(.egMapLabel(label.isBold ? .bold : .medium)).foregroundStyle(.primary)
                        .fixedSize()
                        .frame(width: label.rect.width, height: label.rect.height)
                        .background(Theme.canvas.opacity(0.72), in: Capsule())
                        .position(x: label.rect.midX, y: label.rect.midY)
                }
            }
        }
        .allowsHitTesting(false).accessibilityHidden(true)
    }

    static func labels(camera: GlobeCamera, size: CGSize, groups: [GlobeGroup], home: GeoPoint?, selection: MapSelection,
                       measure: (String, Bool) -> CGSize) -> [Label] {
        var taken: [CGRect] = [], found: [Label] = []
        let busiest = groups.first?.connections ?? 1
        if let home, let at = camera.point(of: home, in: size) {
            let own = measure(tr("You"), true)
            let rect = CGRect(x: at.x + 10, y: at.y - own.height / 2, width: own.width, height: own.height)
            taken += [rect, CGRect(x: at.x - 6, y: at.y - 6, width: 12, height: 12)]
            found.append(Label(id: "home", text: tr("You"), isBold: true, rect: rect))
        }
        let bounds = CGRect(origin: .zero, size: size)
        let shown = groups.compactMap { group -> (group: GlobeGroup, at: CGPoint, radius: CGFloat)? in
            guard let at = camera.point(of: group.at, in: size), bounds.contains(at) else { return nil }
            return (group, at, CGFloat(GlobeLook.radius(group, most: busiest)))
        }
        taken += shown.map { CGRect(x: $0.at.x - $0.radius, y: $0.at.y - $0.radius, width: $0.radius * 2, height: $0.radius * 2) }
        let hasSelection = selection.countryCode != nil
        let named = hasSelection ? shown.filter { $0.group.belongs(to: selection) } : Array(shown.prefix(camera.zoom < 2 ? 10 : 60))
        for item in named {
            let own = measure(item.group.title, hasSelection), y = item.at.y - own.height / 2
            let sides = [CGRect(x: item.at.x + item.radius + 4, y: y, width: own.width, height: own.height),
                         CGRect(x: item.at.x - item.radius - 4 - own.width, y: y, width: own.width, height: own.height),
                         CGRect(x: item.at.x - own.width / 2, y: item.at.y - item.radius - 2 - own.height, width: own.width, height: own.height),
                         CGRect(x: item.at.x - own.width / 2, y: item.at.y + item.radius + 2, width: own.width, height: own.height)]
            guard let rect = sides.first(where: { side in
                bounds.contains(side) && !taken.contains { $0.intersects(side.insetBy(dx: -2, dy: -1)) }
            }) else { continue }
            taken.append(rect)
            found.append(Label(id: item.group.id, text: item.group.title, isBold: hasSelection, rect: rect))
        }
        return found
    }
}

final class GlobeLabelSizes {
    private struct Key: Hashable { var text: String; var isBold: Bool }
    private var known: [Key: CGSize] = [:]

    func size(of text: String, isBold: Bool) -> CGSize {
        let key = Key(text: text, isBold: isBold)
        if let size = known[key] { return size }
        let font = NSFont.systemFont(ofSize: Font.egMapLabelSize, weight: isBold ? .bold : .medium)
        let measured = NSAttributedString(string: text, attributes: [.font: font]).size()
        let size = CGSize(width: ceil(measured.width) + GlobeLabels.groundPadding * 2, height: ceil(measured.height))
        if known.count > 2_000 { known.removeAll() }
        known[key] = size
        return size
    }
}
