import SwiftUI
import MapKit
import ENGFCore

enum MapStyleChoice: String, CaseIterable, Identifiable {
    case outlines, standard, satellite

    var id: String { rawValue }

    var title: String {
        switch self { case .outlines: "Outlines"; case .standard: "Map"; case .satellite: "Satellite" }
    }

    var systemImage: String {
        switch self { case .outlines: "globe"; case .standard: "map"; case .satellite: "globe.americas.fill" }
    }

    var usesAppleMaps: Bool { self != .outlines }

    var detail: String {
        switch self {
        case .outlines: "Drawn by eNGF, works offline"
        case .standard, .satellite: "Apple Maps, loads map imagery from Apple"
        }
    }

    var mapStyle: MapStyle {
        switch self {
        case .outlines, .standard: .standard(elevation: .realistic, emphasis: .muted, pointsOfInterest: .excludingAll)
        case .satellite: .hybrid(elevation: .realistic, pointsOfInterest: .excludingAll)
        }
    }
}

struct AppleMapView: View {
    let style: MapStyleChoice
    let geometry: MapGeometry
    let aggregate: MapAggregate
    let home: CLLocationCoordinate2D?
    let showLines: Bool
    let selection: MapSelection
    let onSelect: (MapSelection) -> Void
    var homeMenu: MapHomeMenu? = nil

    @State private var position: MapCameraPosition = .automatic
    @State private var pointsPerDegree: CGFloat = 2.5
    @State private var tapped: MapSelection?
    @State private var pointer = MapPointer()
    @State private var visibleRegion: MKCoordinateRegion?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        GeometryReader { geo in
            let clusters = MapClustering.cluster(Self.mercatorMarks(aggregate), scale: pointsPerDegree)
            let maximum = clusters.map(\.connections).max() ?? 0
            MapReader { proxy in
                Map(position: $position, interactionModes: .all) {
                    if let code = selection.countryCode, let country = geometry.country(code: code) {
                        ForEach(Array(country.rings.enumerated()), id: \.offset) { _, ring in
                            MapPolygon(coordinates: ring.map(Self.coordinate(base:)))
                                .foregroundStyle(Theme.accent.opacity(selection.cityID == nil ? 0.28 : 0.14))
                                .stroke(Theme.accent, lineWidth: 1.5)
                        }
                    }
                    if showLines, let home {
                        ForEach(clusters) { cluster in
                            let emphasised = isEmphasised(cluster)
                            MapPolyline(coordinates: [home, coordinate(of: cluster)], contourStyle: .geodesic)
                                .stroke((cluster.isDenied ? Theme.denied : Theme.accent).opacity(emphasised ? 0.95 : 0.55),
                                        style: StrokeStyle(lineWidth: emphasised ? 2.6 : 1.4, lineCap: .round,
                                                           dash: cluster.isDenied ? [5, 4] : []))
                        }
                    }
                    ForEach(clusters) { cluster in
                        Annotation(title(of: cluster), coordinate: coordinate(of: cluster), anchor: .center) {
                            MapMarkerDot(diameter: MapPinMark.diameter(connections: cluster.connections, maximum: maximum),
                                         connections: cluster.connections, isDenied: cluster.isDenied, isGroup: cluster.isGroup,
                                         isSelected: isSelected(cluster))
                                .onTapGesture { select(cluster, in: geo.size) }
                                .help(tooltip(for: cluster))
                                .accessibilityLabel(tooltip(for: cluster))
                                .accessibilityAddTraits(.isButton)
                        }
                    }
                    if let home {
                        Annotation("You", coordinate: home, anchor: .center) {
                            Circle().fill(.white).frame(width: 12, height: 12)
                                .overlay(Circle().strokeBorder(.black.opacity(0.8), lineWidth: 2.5))
                                .shadow(color: .black.opacity(0.3), radius: 2)
                                .accessibilityLabel("This Mac")
                        }
                    }
                }
                .mapStyle(style.mapStyle)
                .mapControls {
                    MapZoomStepper()
                    MapCompass()
                    MapPitchToggle()
                    MapScaleView()
                }
                .onMapCameraChange(frequency: .onEnd) { context in
                    if visibleRegion == nil { position = .region(context.region) }
                    visibleRegion = context.region
                    let span = max(context.region.span.longitudeDelta, 1e-4)
                    let scale = geo.size.width / span
                    if abs(scale - pointsPerDegree) / max(pointsPerDegree, 1e-6) > 0.01 { pointsPerDegree = scale }
                }
                .overlay {
                    MapScrollCatcher { zoomWithWheel($0, size: geo.size) }.allowsHitTesting(false)
                }
                .onTapGesture { location in
                    tapMap(at: location, proxy: proxy, clusters: clusters, maximum: maximum)
                }
                .onContinuousHover { phase in
                    if case .active(let p) = phase { pointer.location = p }
                }
                .contextMenu {
                    if let homeMenu {
                        homeMenu.items {
                            guard let point = pointer.location, let c = proxy.convert(point, from: .local) else { return nil }
                            return GeoPoint(longitude: c.longitude, latitude: c.latitude)
                        }
                    }
                }
                .overlay(alignment: .bottomLeading) { fitButton.padding(10) }
                .onChange(of: selection) { _, new in reveal(new) }
            }
        }
    }


    private func zoomWithWheel(_ event: MapScrollEvent, size: CGSize) -> Bool {
        guard !event.isPrecise || event.commandHeld, let region = visibleRegion, size.width > 0, size.height > 0 else { return false }
        let factor = min(max(exp(-event.delta.height * (event.isPrecise ? 0.01 : 0.12)), 0.2), 5)
        let target = Self.zoomed(region, factor: factor, at: event.location, size: size)
        visibleRegion = target
        Task { @MainActor in
            if let latest = visibleRegion { position = .region(latest) }
        }
        return true
    }

    private static func mercator(_ latitude: Double) -> Double { log(tan(.pi / 4 + min(max(latitude, -85), 85) * .pi / 360)) }
    private static func latitude(mercator y: Double) -> Double { (2 * atan(exp(y)) - .pi / 2) * 180 / .pi }

    static func coordinate(at point: CGPoint, size: CGSize, region: MKCoordinateRegion) -> CLLocationCoordinate2D {
        let degreesPerPoint = region.span.longitudeDelta / size.width
        let y = mercator(region.center.latitude) + (size.height / 2 - point.y) * degreesPerPoint * .pi / 180
        return CLLocationCoordinate2D(latitude: latitude(mercator: y),
                                      longitude: region.center.longitude + (point.x - size.width / 2) * degreesPerPoint)
    }

    static func zoomed(_ region: MKCoordinateRegion, factor: Double, at point: CGPoint, size: CGSize) -> MKCoordinateRegion {
        let under = coordinate(at: point, size: size, region: region)
        let longitudeDelta = min(max(region.span.longitudeDelta * factor, 0.0005), 360)
        let ratio = longitudeDelta / region.span.longitudeDelta
        let y = mercator(under.latitude) + (mercator(region.center.latitude) - mercator(under.latitude)) * ratio
        let centre = CLLocationCoordinate2D(latitude: min(max(latitude(mercator: y), -80), 80),
                                            longitude: under.longitude + (region.center.longitude - under.longitude) * ratio)
        let latitudeDelta = min(max(region.span.latitudeDelta * ratio, 0.0005), 150)
        return MKCoordinateRegion(center: centre, span: MKCoordinateSpan(latitudeDelta: latitudeDelta, longitudeDelta: longitudeDelta))
    }


    static func mercatorMarks(_ aggregate: MapAggregate) -> [MapPinMark] {
        aggregate.pins.compactMap { pin in
            guard MapProjection.isValid(latitude: pin.latitude, longitude: pin.longitude) else { return nil }
            let lat = min(max(pin.latitude, -85), 85) * .pi / 180
            let y = -log(tan(.pi / 4 + lat / 2)) * 180 / .pi
            return MapPinMark(id: pin.id, countryCode: pin.countryCode, base: CGPoint(x: pin.longitude + 180, y: y),
                              connections: pin.connections, isDenied: pin.allDenied, denied: pin.denied, name: pin.city)
        }
    }

    static func coordinate(base: CGPoint) -> CLLocationCoordinate2D {
        let g = MapProjection.unproject(base)
        return CLLocationCoordinate2D(latitude: g.latitude, longitude: g.longitude)
    }

    private func coordinate(of cluster: MapCluster) -> CLLocationCoordinate2D {
        let pin = aggregate.pin(id: cluster.leader.id)
        return CLLocationCoordinate2D(latitude: pin?.latitude ?? 0, longitude: pin?.longitude ?? 0)
    }

    private func title(of cluster: MapCluster) -> String {
        let name = cluster.leader.name
        guard !name.isEmpty else { return "" }
        return cluster.isGroup ? "\(name) +\(cluster.members.count - 1)" : name
    }

    private func tooltip(for cluster: MapCluster) -> String {
        var counts = "\(Formatting.count(cluster.connections - cluster.denied)) allowed"
        if cluster.denied > 0 { counts += ", \(Formatting.count(cluster.denied)) denied" }
        if cluster.isGroup {
            let names = cluster.members.prefix(3).compactMap { aggregate.pin(id: $0.id)?.placeName }
            let more = cluster.members.count - names.count
            return "\(cluster.members.count) places: \(names.joined(separator: ", "))\(more > 0 ? " and \(more) more" : "")\n\(counts)\nClick to zoom in"
        }
        guard let pin = aggregate.pin(id: cluster.leader.id) else { return counts }
        var lines = [pin.hasCity ? "\(pin.placeName), \(pin.country)" : pin.country, counts]
        if let apps = aggregate.pinApps[pin.id] { lines.append("\(apps) \(apps == 1 ? "application" : "applications")") }
        lines.append("Data \(Formatting.bytes(aggregate.pinBytes[pin.id] ?? 0))")
        return lines.joined(separator: "\n")
    }

    private func isSelected(_ cluster: MapCluster) -> Bool {
        if let city = selection.cityID { return cluster.contains(placeID: city) }
        guard let code = selection.countryCode else { return false }
        return cluster.members.contains { $0.countryCode == code }
    }

    private func isEmphasised(_ cluster: MapCluster) -> Bool { selection.countryCode != nil && isSelected(cluster) }


    private func select(_ cluster: MapCluster, in size: CGSize) {
        if cluster.isGroup {
            let rect = mapRect(cluster.members.compactMap { aggregate.pin(id: $0.id) }
                .map { CLLocationCoordinate2D(latitude: $0.latitude, longitude: $0.longitude) })
            if rect.size.width > 1 || rect.size.height > 1 {
                animate(.rect(padded(rect)))
                return
            }
            return tap(MapSelection(countryCode: cluster.countryCode))
        }
        let place = cluster.leader
        tap(MapSelection(countryCode: place.countryCode, cityID: place.name.isEmpty ? nil : place.id))
    }

    private func tapMap(at location: CGPoint, proxy: MapProxy, clusters: [MapCluster], maximum: Int) {
        let onMarker = clusters.contains { cluster in
            guard let point = proxy.convert(coordinate(of: cluster), to: .local) else { return false }
            let r = MapPinMark.diameter(connections: cluster.connections, maximum: maximum) / 2 + 4
            return hypot(point.x - location.x, point.y - location.y) <= r
        }
        guard !onMarker, let coordinate = proxy.convert(location, from: .local) else { return }
        let code = MapProjection.project(latitude: coordinate.latitude, longitude: coordinate.longitude)
            .flatMap(geometry.countryCode(at:))
        tap(MapSelection(countryCode: code))
    }

    private func tap(_ new: MapSelection) {
        tapped = new
        onSelect(new)
    }

    private func reveal(_ selection: MapSelection) {
        guard selection != tapped else { return }
        tapped = nil
        if let city = aggregate.pin(id: selection.cityID) {
            let centre = CLLocationCoordinate2D(latitude: city.latitude, longitude: city.longitude)
            animate(.region(MKCoordinateRegion(center: centre, span: MKCoordinateSpan(latitudeDelta: 1.5, longitudeDelta: 1.5))))
        } else if let code = selection.countryCode, let country = geometry.country(code: code) {
            if country.bounds.width < 90, country.bounds.height < 60 {
                let corners = [country.bounds.origin, CGPoint(x: country.bounds.maxX, y: country.bounds.maxY)].map(Self.coordinate(base:))
                animate(.rect(padded(mapRect(corners))))
            } else if let label = country.labelPoint {
                animate(.region(MKCoordinateRegion(center: Self.coordinate(base: label),
                                                   span: MKCoordinateSpan(latitudeDelta: 40, longitudeDelta: 60))))
            }
        }
    }

    private func mapRect(_ coordinates: [CLLocationCoordinate2D]) -> MKMapRect {
        coordinates.reduce(MKMapRect.null) { $0.union(MKMapRect(origin: MKMapPoint($1), size: MKMapSize(width: 0, height: 0))) }
    }

    private func padded(_ rect: MKMapRect) -> MKMapRect {
        let pad = max(rect.size.width, rect.size.height) * 0.35 + 20_000
        return rect.insetBy(dx: -pad, dy: -pad)
    }

    private func animate(_ target: MapCameraPosition) {
        if reduceMotion { position = target } else { withAnimation(.smooth(duration: 0.6)) { position = target } }
    }


    private var fitButton: some View {
        Button { animate(.automatic) } label: {
            Label("Fit to Connections", systemImage: "arrow.up.left.and.down.right.magnifyingglass")
                .labelStyle(.iconOnly)
                .font(.system(size: 12, weight: .semibold))
                .frame(width: 28, height: 28)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .floatingGlass(cornerRadius: 10)
        .help("Fit to Connections")
    }
}

struct MapMarkerDot: View {
    let diameter: CGFloat
    let connections: Int
    let isDenied: Bool
    let isGroup: Bool
    let isSelected: Bool

    var body: some View {
        let fill: Color = isDenied ? Theme.denied : Theme.accent
        ZStack {
            if isGroup {
                Circle().fill(fill.opacity(0.55)).overlay(Circle().strokeBorder(.white.opacity(0.9), lineWidth: 1.5))
                    .frame(width: diameter, height: diameter).offset(x: 3, y: -3)
            }
            Circle().fill(fill).overlay(Circle().strokeBorder(.white.opacity(0.9), lineWidth: 1.5))
                .frame(width: diameter, height: diameter)
            if diameter >= 22 {
                Text(MapPinMark.label(for: connections))
                    .font(.system(size: 10, weight: .bold)).monospacedDigit().foregroundStyle(.white)
                    .lineLimit(1).minimumScaleFactor(0.6)
                    .frame(width: diameter - 6)
            }
            if isSelected {
                Circle().strokeBorder(.white, lineWidth: 2).frame(width: diameter + 8, height: diameter + 8)
                    .shadow(color: .black.opacity(0.4), radius: 2)
            }
        }
        .frame(width: diameter + 8, height: diameter + 8)
        .shadow(color: .black.opacity(0.25), radius: 3, y: 1)
        .contentShape(Circle())
    }
}
