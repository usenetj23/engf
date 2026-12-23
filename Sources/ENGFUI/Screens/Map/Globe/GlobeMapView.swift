import ENGFCore
import SwiftUI

struct GlobeMapView: View {
    @Binding var isFlat: Bool
    let aggregate: MapAggregate
    let home: GeoPoint?, showLines: Bool
    let selection: MapSelection
    let onSelect: (MapSelection) -> Void
    let onFocus: (String) -> Void
    let fitToken: String

    @Environment(AppModel.self) private var model
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.mapAsPicture) private var asPicture
    @State private var stage = GlobeStage()
    @State private var renderer: GlobeRenderer?
    @State private var hasFailed = false
    @State private var layout = GlobeLayout()
    @State private var pointer = MapPointer()
    @State private var hover: GlobeTarget?
    @State private var dragStart: GlobeCamera?
    @State private var pinchStart: GlobeCamera?
    @State private var tapped: MapSelection?

    var body: some View {
        GeometryReader { proxy in
            if let renderer {
                content(renderer, size: proxy.size)
            } else if hasFailed {
                EmptyState("Map unavailable", systemImage: "map", message: "The map could not be drawn on this Mac. Choose another style.")
            }
        }
        .background(Theme.cardBackground)
        .task(id: model.detailedWorldMap == nil) { await prepare() }
    }

    private func prepare() async {
        let map = model.detailedWorldMap ?? model.worldMap
        let mesh = await Task.detached(priority: .userInitiated) { GlobeMesh(map) }.value
        guard !Task.isCancelled else { return }
        let new = await GlobeRenderer(mesh: mesh)
        guard !Task.isCancelled else { return }
        renderer = new ?? renderer
        hasFailed = renderer == nil
    }

    private func content(_ renderer: GlobeRenderer, size: CGSize) -> some View {
        var near = GlobeCamera()
        near.zoom = GlobeStage.zoom(ofStep: stage.zoomStep)
        near.flatness = stage.isFlat ? 1 : 0
        let groups = layout.groups(aggregate, pointsPerDegree: near.pointsPerDegree(in: size), isFlat: stage.isFlat)
        let look = colorScheme == .dark ? GlobeLook.dark : .light
        let scene = look.scene(aggregate, groups: groups, home: home, showLines: showLines, selection: selection,
                               hovered: dragStart == nil ? hover : nil, moves: !reduceMotion)
        return ZStack(alignment: .topLeading) {
            if asPicture {
                GlobePicture(renderer: renderer, stage: stage, scene: scene, palette: look.palette, size: size)
            } else {
                GlobeSurface(renderer: renderer, stage: stage, scene: scene, palette: look.palette)
            }
            GlobeLabels(stage: stage, groups: groups, home: home, selection: selection)
            GlobeWheel { wheel($0, in: size) }.allowsHitTesting(false)
            if dragStart == nil, let hover, let content = tooltip(for: hover, groups: groups) {
                MapTooltip(content: content, pointer: pointer, size: size)
            }
        }
        .contentShape(Rectangle())
        .gesture(drag(in: size))
        .simultaneousGesture(pinch(in: size))
        .simultaneousGesture(SpatialTapGesture().onEnded { select(at: $0.location, in: size, groups: groups) })
        .simultaneousGesture(TapGesture(count: 2).onEnded { focusSelected() })
        .onContinuousHover { phase in
            switch phase {
            case .active(let point):
                pointer.location = point
                let found = hit(at: point, in: size, groups: groups)
                if found != hover { hover = found }
            case .ended:
                hover = nil
            }
        }
        .pointerStyle(dragStart != nil ? .grabActive : hover == nil ? .grabIdle : .link)
        .contextMenu {
            if let code = hover?.countryCode {
                MapPlaceItems(code: code, name: countryName(code), onFocus: onFocus)
                Divider()
            }
            HomeLocationItems { pointer.location.flatMap { stage.camera.place(at: $0, in: size) } }
        }
        .focusable()
        .focusEffectDisabled()
        .onKeyPress(phases: [.down, .repeat]) { key($0, in: size) }
        .accessibilityRepresentation { list }
        .overlay(alignment: .bottomTrailing) { controls(in: size).padding(Theme.Spacing.floating) }
        .onAppear { stage.set(whole(in: size)) }
        .onChange(of: size) { _, new in stage.set(stage.camera.clamped(in: new)) }
        .onChange(of: isFlat) { _, flat in
            var next = stage.target
            next.flatness = flat ? 1 : 0
            go(to: next.clamped(in: size), in: 0.9)
        }
        .onChange(of: selection) { _, new in reveal(new, in: size) }
        .onChange(of: fitToken) { go(to: whole(in: size)) }
    }

    private func start(in size: CGSize) -> GlobeCamera {
        var camera = GlobeCamera()
        if let home { camera.longitude = home.longitude - 22; camera.latitude = min(max(home.latitude - 18, -35), 35) }
        if isFlat { camera = GlobeCamera(longitude: 0, latitude: 13, flatness: 1) }
        return camera.clamped(in: size)
    }

    private func countryName(_ code: String) -> String {
        aggregate.stat(for: code)?.country ?? model.worldMap.country(code: code)?.name ?? code
    }


    private func hit(at point: CGPoint, in size: CGSize, groups: [GlobeGroup]) -> GlobeTarget? {
        let camera = stage.camera, busiest = groups.first?.connections ?? 1
        var best: (group: GlobeGroup, distance: CGFloat)?
        for group in groups {
            guard let at = camera.point(of: group.at, in: size) else { continue }
            let distance = hypot(at.x - point.x, at.y - point.y)
            guard distance <= max(CGFloat(GlobeLook.radius(group, most: busiest)) + 2, 8), distance <= best?.distance ?? .infinity else { continue }
            best = (group, distance)
        }
        if let best { return .marker(best.group.id, country: best.group.leader.countryCode) }
        return camera.place(at: point, in: size).flatMap { renderer?.mesh.countryCode(at: $0) }.map(GlobeTarget.country)
    }

    private func tooltip(for hit: GlobeTarget, groups: [GlobeGroup]) -> MapTooltip.Content? {
        switch hit {
        case .marker(let id, _): groups.first { $0.id == id }.map { .group($0, in: aggregate) }
        case .country(let code): .country(code, name: countryName(code), in: aggregate)
        }
    }


    private func select(at point: CGPoint, in size: CGSize, groups: [GlobeGroup]) {
        switch hit(at: point, in: size, groups: groups) {
        case .marker(let id, let code):
            guard let group = groups.first(where: { $0.id == id }) else { return }
            if group.isGroup, !group.isOneSpot, stage.camera.zoom < GlobeCamera.zooms.upperBound,
               let closer = stage.camera.fitting(group.places, in: size, closest: GlobeCamera.zooms.upperBound) {
                return go(to: closer)
            }
            choose(MapSelection(countryCode: code, cityID: !group.isGroup && group.leader.hasCity ? group.leader.id : nil))
        case .country(let code): choose(MapSelection(countryCode: code))
        case nil: choose(MapSelection())
        }
    }

    private func focusSelected() {
        if let code = selection.countryCode, aggregate.stat(for: code) != nil { onFocus(code) }
    }

    private func choose(_ new: MapSelection) { tapped = new; onSelect(new) }

    private func reveal(_ new: MapSelection, in size: CGSize) {
        defer { tapped = nil }
        guard new != tapped else { return }
        if let city = aggregate.pin(id: new.cityID) {
            go(to: stage.camera.centred(on: GeoPoint(longitude: city.longitude, latitude: city.latitude), closest: 6, in: size))
        } else if let code = new.countryCode, let place = model.worldMap.country(code: code)?.labelPoint {
            go(to: stage.camera.centred(on: place, closest: 1.6, in: size))
        }
    }


    private func go(to camera: GlobeCamera, in seconds: Double = 0.6) { stage.go(to: camera, duration: reduceMotion ? 0 : seconds) }

    private var places: [GeoPoint] { aggregate.pins.map { GeoPoint(longitude: $0.longitude, latitude: $0.latitude) } }

    private func whole(in size: CGSize) -> GlobeCamera {
        let start = start(in: size)
        guard model.viewScope.country != nil || model.viewScope.app != nil else { return start }
        return start.fitting(places, in: size) ?? start
    }

    private func drag(in size: CGSize) -> some Gesture {
        DragGesture(minimumDistance: 3).onChanged { value in
            let from = dragStart ?? stage.camera
            if dragStart == nil { dragStart = from }
            stage.set(from.dragged(by: value.translation, in: size))
        }
            .onEnded { value in
                if let dragStart, !reduceMotion {
                    stage.go(to: dragStart.dragged(by: value.predictedEndTranslation, in: size), duration: 0.8)
                }
                dragStart = nil
            }
    }

    private func pinch(in size: CGSize) -> some Gesture {
        MagnifyGesture()
            .onChanged { value in
                if pinchStart == nil { pinchStart = stage.camera }
                if let pinchStart { stage.set(pinchStart.zoomed(by: value.magnification, about: value.startLocation, in: size)) }
            }
            .onEnded { _ in pinchStart = nil }
    }

    private func wheel(_ event: GlobeWheelEvent, in size: CGSize) -> Bool {
        if event.isPrecise && !event.isCommandDown {
            stage.set(stage.camera.dragged(by: event.delta, in: size))
        } else {
            stage.set(stage.camera.zoomed(by: exp(event.delta.height * (event.isPrecise ? 0.01 : 0.12)), about: event.location, in: size))
        }
        return true
    }

    private func zoom(by factor: Double, in size: CGSize) {
        go(to: stage.target.zoomed(by: factor, about: CGPoint(x: size.width / 2, y: size.height / 2), in: size), in: 0.3)
    }

    private func key(_ press: KeyPress, in size: CGSize) -> KeyPress.Result {
        let step: CGFloat = 40
        func move(_ x: CGFloat, _ y: CGFloat) { stage.set(stage.camera.dragged(by: CGSize(width: x, height: y), in: size)) }
        switch press.key {
        case .leftArrow: move(step, 0)
        case .rightArrow: move(-step, 0)
        case .upArrow: move(0, step)
        case .downArrow: move(0, -step)
        case .escape:
            if selection == MapSelection() { return .ignored }
            choose(selection.cityID == nil ? MapSelection() : MapSelection(countryCode: selection.countryCode))
        default:
            switch press.characters {
            case "+", "=": zoom(by: 1.5, in: size)
            case "-", "_": zoom(by: 1 / 1.5, in: size)
            case "0": go(to: start(in: size))
            case "f", "F": fitAll(in: size)
            default: return .ignored
            }
        }
        return .handled
    }

    private func fitAll(in size: CGSize) {
        if let camera = stage.camera.fitting(places, in: size) { go(to: camera) }
    }


    private func controls(in size: CGSize) -> some View {
        VStack(spacing: 0) {
            control(isFlat ? "Show as Globe" : "Show as Flat Map", isFlat ? "globe" : "map") { isFlat.toggle() }
            Divider().frame(width: 28)
            control("Zoom In", "plus") { zoom(by: 1.6, in: size) }
            Divider().frame(width: 28)
            control("Zoom Out", "minus") { zoom(by: 1 / 1.6, in: size) }
            Divider().frame(width: 28)
            control("Fit to Connections", "arrow.up.left.and.down.right.magnifyingglass") { fitAll(in: size) }
                .disabled(aggregate.pins.isEmpty)
            Divider().frame(width: 28)
            control("Reset View", "arrow.counterclockwise") { go(to: start(in: size)) }
        }
        .floatingGlass(cornerRadius: Theme.Radius.control)
    }

    private func control(_ title: String, _ symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol).font(.system(size: 12, weight: .semibold)).frame(width: 28, height: 28).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(title).accessibilityLabel(title)
    }


    private var list: some View {
        List {
            ForEach(aggregate.countries) { stat in
                let isChosen = stat.countryCode == selection.countryCode
                Button("\(stat.country), \(Self.counts(stat.connections, denied: stat.denied)), \(Formatting.bytes(stat.bytes))") {
                    onSelect(MapSelection(countryCode: stat.countryCode))
                }
                .accessibilityAddTraits(isChosen && selection.cityID == nil ? .isSelected : [])
                if isChosen {
                    ForEach(aggregate.cities(in: selection.countryCode)) { pin in
                        Button("\(pin.placeName), \(Self.counts(pin.connections, denied: pin.denied))") {
                            onSelect(MapSelection(countryCode: pin.countryCode, cityID: pin.id))
                        }
                        .accessibilityAddTraits(pin.id == selection.cityID ? .isSelected : [])
                    }
                }
            }
        }
        .accessibilityLabel("Connection map")
    }

    private static func counts(_ connections: Int, denied: Int) -> String {
        "\(Formatting.count(connections)) \(connections == 1 ? "connection" : "connections")" + (denied > 0 ? ", \(Formatting.count(denied)) denied" : "")
    }
}

private struct GlobePicture: View {
    let renderer: GlobeRenderer
    let stage: GlobeStage
    let scene: GlobeScene
    let palette: GlobePalette
    let size: CGSize

    var body: some View {
        if let image = picture() { Image(decorative: image, scale: 2) }
    }

    private func picture() -> CGImage? {
        renderer.load(scene, palette: palette)
        return renderer.image(camera: stage.camera, size: size, time: 0.4)
    }
}

struct MapPlaceItems: View {
    @Environment(AppModel.self) private var model
    let code, name: String
    let onFocus: (String) -> Void

    var body: some View {
        Button("Show Only \(name)", systemImage: "viewfinder.circle") { onFocus(code) }
        Button("Show in Network Monitor", systemImage: "list.bullet.rectangle") {
            model.filterEverything(byCountry: code, name: name)
            model.navigate(to: .networkMonitor)
        }
        Button("Block \(name)…", systemImage: "hand.raised") { model.presentNewRuleEditor(blockingCountry: code, name: name) }
    }
}

struct HomeLocationItems: View {
    @Environment(AppModel.self) private var model
    let place: () -> GeoPoint?

    var body: some View {
        Button("Set My Location Here", systemImage: "mappin.and.ellipse", action: pinHere)
        if model.settings.homeLocationSource == .pinned {
            Button("Remove My Pinned Location", systemImage: "mappin.slash") { model.removePinnedHomeLocation() }
        }
    }

    private func pinHere() {
        guard let spot = place(), HomeLocation.isValid(spot) else { return }
        model.pinHomeLocation(latitude: spot.latitude, longitude: spot.longitude)
    }
}
