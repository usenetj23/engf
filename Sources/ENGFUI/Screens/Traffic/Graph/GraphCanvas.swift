import ENGFCore
import SwiftUI

final class GraphDrawing {
    private let geometry = Remembered<Key, GraphGeometry>()
    private struct Key: Equatable { var scene: GraphScene; var size: CGSize }

    func geometry(of scene: GraphScene, size: CGSize) -> GraphGeometry {
        geometry.value(for: Key(scene: scene, size: size)) { GraphGeometry(scene, size: size) }
    }

    struct TextStyle: Hashable {
        enum Ink { case primary, secondary, accent, onAccent }
        var size: CGFloat, weight: NSFont.Weight, ink: Ink
        static let name = TextStyle(size: 11.5, weight: .semibold, ink: .primary)
        static let host = TextStyle(size: 11, weight: .regular, ink: .primary)
        static let detail = TextStyle(size: 10, weight: .regular, ink: .secondary)
        static let group = TextStyle(size: 11, weight: .semibold, ink: .secondary)
        static let badge = TextStyle(size: 10, weight: .semibold, ink: .onAccent)
    }

    private struct TextKey: Hashable { var text: String; var style: TextStyle; var dark: Bool }
    private var texts: [TextKey: (image: Image, size: CGSize)] = [:]

    func text(_ text: String, _ style: TextStyle, dark: Bool) -> (image: Image, size: CGSize) {
        let key = TextKey(text: text, style: style, dark: dark)
        if let known = texts[key] { return known }
        let color: NSColor = switch style.ink {
        case .primary: .labelColor
        case .secondary: .secondaryLabelColor
        case .accent: .controlAccentColor
        case .onAccent: .white
        }
        let string = NSAttributedString(string: text, attributes: [.font: NSFont.systemFont(ofSize: style.size, weight: style.weight), .foregroundColor: color])
        let size = CGSize(width: ceil(string.size().width), height: ceil(string.size().height))
        let image = NSImage(size: size)
        let scale: CGFloat = 2
        if size.width > 0, let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * scale), pixelsHigh: Int(size.height * scale), bitsPerSample: 8,
                                                     samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) {
            rep.size = size
            (NSAppearance(named: dark ? .darkAqua : .aqua) ?? .currentDrawing()).performAsCurrentDrawingAppearance {
                NSGraphicsContext.saveGraphicsState()
                NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
                string.draw(at: .zero)
                NSGraphicsContext.restoreGraphicsState()
            }
            image.addRepresentation(rep)
        }
        if texts.count > 600 { texts.removeAll() }
        let drawn = (Image(nsImage: image), size)
        texts[key] = drawn
        return drawn
    }
}

@Observable
final class GraphPointer {
    var target: GraphTarget?
    let place = MapPointer()
}

struct GraphCanvas: View {
    let scene: GraphScene
    @Binding var selection: GraphTarget?
    let pointer: GraphPointer
    var insets = EdgeInsets()
    let open: (GraphTarget) -> Void

    @Environment(AppModel.self) private var model
    @State private var drawing = GraphDrawing()
    @State private var viewport = GraphViewport()
    @State private var lastDrag: CGSize = .zero
    @State private var lastMagnify: CGFloat = 1
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.controlActiveState) private var activeState
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var isWindowVisible = true

    private static let framesPerSecond: Double = 20
    private static let framesPerSecondUnfocused: Double = 10

    var body: some View {
        GeometryReader { proxy in
            let free = CGSize(width: max(1, proxy.size.width - insets.leading - insets.trailing), height: max(1, proxy.size.height - insets.top - insets.bottom))
            let geometry = drawing.geometry(of: scene, size: free)
            let local = { (p: CGPoint) in CGPoint(x: p.x - insets.leading, y: p.y - insets.top) }
            let target = { (p: CGPoint) in geometry.target(at: viewport.layoutPoint(for: local(p), center: geometry.center), zoom: viewport.zoom) ?? center(at: local(p), geometry) }
            ZStack {
                GraphPicture(scene: scene, geometry: geometry, size: free, zoom: viewport.zoom, selection: selection, insets: insets,
                             isDark: colorScheme == .dark, drawing: drawing).equatable()
                    .offset(viewport.pan)
                    .clipped()
                if !reduceMotion, isWindowVisible, activeState != .inactive, GraphLights.moves(geometry) {
                    let lit = GraphEmphasis.lit(geometry, selection: selection), viewport = viewport, offset = CGPoint(x: insets.leading, y: insets.top)
                    GraphLightsLayer(frame: { GraphLights(geometry, viewport: viewport, lit: lit, offset: offset, time: $0) },
                                     framesPerSecond: activeState == .key ? Self.framesPerSecond : Self.framesPerSecondUnfocused)
                }
            }
            .background(WindowVisibilityProbe(isVisible: $isWindowVisible))
            .contentShape(Rectangle())
            .gesture(SpatialTapGesture(count: 2).onEnded { if let hit = target($0.location) { open(hit) } })
            .simultaneousGesture(SpatialTapGesture().onEnded { tap in
                let hit = target(tap.location)
                if case .more = hit, let hit { open(hit) } else { selection = hit }
            })
            .gesture(DragGesture(minimumDistance: 4).onChanged { drag in
                viewport = viewport.panned(by: CGSize(width: drag.translation.width - lastDrag.width, height: drag.translation.height - lastDrag.height))
                lastDrag = drag.translation
            }.onEnded { _ in lastDrag = .zero })
            .gesture(MagnifyGesture().onChanged { pinch in
                viewport = viewport.zoomed(by: pinch.magnification / lastMagnify, about: local(pinch.startLocation), center: geometry.center)
                lastMagnify = pinch.magnification
            }.onEnded { _ in lastMagnify = 1 })
            .scrollWheelZoom { factor, location in viewport = viewport.zoomed(by: factor, about: local(location), center: geometry.center) }
            .onContinuousHover { phase in
                let hit: GraphTarget? = if case .active(let p) = phase { target(p) } else { nil }
                if case .active(let p) = phase, hit != nil { pointer.place.location = p }
                if pointer.target != hit { pointer.target = hit }
            }
            .overlay(alignment: .bottomTrailing) { zoomControls(geometry) }
            .onChange(of: scene.groups.map(\.id)) { viewport = GraphViewport() }
            .accessibilityElement(children: .contain)
            .accessibilityLabel(tr("Traffic graph##network"))
            .accessibilityChildren {
                ForEach(geometry.nodes, id: \.node.id) { placed in
                    Button("\(placed.node.title), \(geometry.groups[placed.group].group.title)") { selection = placed.node.target }
                }
            }
        }
    }

    private func center(at point: CGPoint, _ geometry: GraphGeometry) -> GraphTarget? {
        let p = viewport.layoutPoint(for: point, center: geometry.center)
        return hypot(p.x - geometry.center.x, p.y - geometry.center.y) <= scene.center.radius * geometry.scale + 6 ? scene.center.target : nil
    }

    private func zoomControls(_ geometry: GraphGeometry) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Button(tr("Zoom Out"), systemImage: "minus.magnifyingglass") { viewport = viewport.zoomed(by: 0.8, about: geometry.center, center: geometry.center) }
            Text("\(Int((viewport.zoom * geometry.scale * 100).rounded())) %").font(.callout).tabularNumbers().foregroundStyle(.secondary).frame(width: 48)
            Button(tr("Zoom In"), systemImage: "plus.magnifyingglass") { viewport = viewport.zoomed(by: 1.25, about: geometry.center, center: geometry.center) }
            Divider().frame(height: 16)
            Button(tr("Fit"), systemImage: "arrow.up.left.and.arrow.down.right") { viewport = GraphViewport() }.disabled(viewport == GraphViewport())
        }
        .labelStyle(.iconOnly).buttonStyle(.borderless)
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .floatingGlass()
        .padding(Theme.Spacing.m)
    }
}
