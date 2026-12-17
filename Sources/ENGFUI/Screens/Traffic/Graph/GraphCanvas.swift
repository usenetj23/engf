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

    private static let framesPerSecond: Double = 20
    private static let dimmed = 0.22

    var body: some View {
        GeometryReader { proxy in
            let free = CGSize(width: max(1, proxy.size.width - insets.leading - insets.trailing), height: max(1, proxy.size.height - insets.top - insets.bottom))
            let geometry = drawing.geometry(of: scene, size: free)
            let local = { (p: CGPoint) in CGPoint(x: p.x - insets.leading, y: p.y - insets.top) }
            let target = { (p: CGPoint) in geometry.target(at: viewport.layoutPoint(for: local(p), center: geometry.center), zoom: viewport.zoom) ?? center(at: local(p), geometry) }
            ZStack {
                Canvas { gc, _ in
                    gc.translateBy(x: insets.leading, y: insets.top)
                    draw(&gc, geometry)
                }
                if !reduceMotion, activeState != .inactive, geometry.nodes.contains(where: { $0.node.isActive || $0.node.isAlert }) {
                    TimelineView(.animation(minimumInterval: 1 / Self.framesPerSecond)) { context in
                        Canvas { gc, _ in
                            gc.translateBy(x: insets.leading, y: insets.top)
                            drawMotion(&gc, geometry, time: context.date.timeIntervalSinceReferenceDate)
                        }
                    }
                    .allowsHitTesting(false)
                }
            }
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
            .accessibilityLabel("Traffic graph")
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
            Button("Zoom Out", systemImage: "minus.magnifyingglass") { viewport = viewport.zoomed(by: 0.8, about: geometry.center, center: geometry.center) }
            Text("\(Int((viewport.zoom * geometry.scale * 100).rounded())) %").font(.callout).tabularNumbers().foregroundStyle(.secondary).frame(width: 48)
            Button("Zoom In", systemImage: "plus.magnifyingglass") { viewport = viewport.zoomed(by: 1.25, about: geometry.center, center: geometry.center) }
            Divider().frame(height: 16)
            Button("Fit", systemImage: "arrow.up.left.and.arrow.down.right") { viewport = GraphViewport() }.disabled(viewport == GraphViewport())
        }
        .labelStyle(.iconOnly).buttonStyle(.borderless)
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .floatingGlass()
        .padding(Theme.Spacing.m)
    }


    private var isDimming: Bool { switch selection { case .host, .device, .group: true; default: false } }

    private func isLit(_ placed: GraphGeometry.Node, _ geometry: GraphGeometry) -> Bool {
        guard isDimming, let selection else { return true }
        if case .group(let id) = selection { return geometry.groups[placed.group].group.id == id }
        return placed.node.target == selection
    }


    private func line(_ placed: GraphGeometry.Node, from start: CGPoint) -> Path {
        Path { path in
            path.move(to: start)
            path.addQuadCurve(to: placed.at, control: placed.bend)
        }
    }

    private func draw(_ gc: inout GraphicsContext, _ geometry: GraphGeometry) {
        let dark = colorScheme == .dark, zoom = viewport.zoom, center = geometry.center
        let hub = viewport.screenPoint(for: center, center: center)
        func screen(_ p: CGPoint) -> CGPoint { viewport.screenPoint(for: p, center: center) }
        let transform = CGAffineTransform(translationX: hub.x, y: hub.y).scaledBy(x: zoom, y: zoom).translatedBy(x: -center.x, y: -center.y)
        let lit = geometry.nodes.map { isLit($0, geometry) }
        let litGroups = Set(zip(geometry.nodes, lit).filter(\.1).map(\.0.group))

        if let outer = geometry.rings.last, outer.width > 0 {
            let box = CGRect(x: hub.x - outer.width * zoom, y: hub.y - outer.height * zoom, width: outer.width * 2 * zoom, height: outer.height * 2 * zoom)
            var glow = gc
            glow.translateBy(x: hub.x, y: hub.y)
            glow.scaleBy(x: outer.width / max(outer.height, 1), y: 1)
            let radius = outer.height * zoom
            glow.fill(Path(ellipseIn: CGRect(x: -radius, y: -radius, width: radius * 2, height: radius * 2)),
                      with: .radialGradient(Gradient(colors: [scene.center.color.opacity(dark ? 0.16 : 0.10), .clear]), center: .zero, startRadius: 0, endRadius: radius))
            for ring in geometry.rings {
                gc.stroke(Path(ellipseIn: CGRect(x: box.midX - ring.width * zoom, y: box.midY - ring.height * zoom, width: ring.width * 2 * zoom, height: ring.height * 2 * zoom)),
                          with: .color(.secondary.opacity(0.12)), style: StrokeStyle(lineWidth: 1, dash: [3, 5]))
            }
        }

        for (index, group) in geometry.groups.enumerated() {
            guard let sector = group.sector?.applying(transform) else { continue }
            let strength = litGroups.contains(index) ? 1 : 0.4
            gc.fill(sector, with: .color(group.group.color.opacity((dark ? 0.14 : 0.10) * strength)))
            gc.stroke(sector, with: .color(group.group.color.opacity(0.28 * strength)), lineWidth: selection == .group(group.group.id) ? 2 : 1)
        }

        for (index, group) in geometry.groups.enumerated() {
            guard let at = group.hub else { continue }
            let isLit = litGroups.contains(index), isActive = group.group.isActive
            let path = Path { $0.move(to: center); $0.addLine(to: at) }.applying(transform)
            let color = isDimming && isLit ? Theme.accent : isActive ? Theme.allowed : Color.secondary
            gc.stroke(path, with: .color(color.opacity(isLit ? (isDimming || isActive ? 0.75 : 0.35) : 0.1)), lineWidth: isDimming && isLit ? 2.5 : isActive ? 2 : 1.2)
        }
        for (placed, isLit) in zip(geometry.nodes, lit) {
            let node = placed.node
            let start = geometry.groups[placed.group].hub ?? center
            let path = line(placed, from: start).applying(transform)
            let isPicked = isDimming && isLit
            let color = isPicked ? Theme.accent : node.isAlert ? Theme.denied : node.isActive ? Theme.allowed : node.look == .disc ? Color.secondary : node.color
            if isPicked { gc.stroke(path, with: .color(Theme.accent.opacity(0.25)), style: StrokeStyle(lineWidth: 7, lineCap: .round)) }
            gc.stroke(path, with: .color(color.opacity(isLit ? (isPicked ? 0.95 : node.isActive || node.isAlert ? 0.6 : 0.35) : 0.08)),
                      style: StrokeStyle(lineWidth: isPicked ? 2.5 : node.isActive ? 1.8 : 1, lineCap: .round, dash: node.isAway ? [4, 5] : []))
        }

        for (index, group) in geometry.groups.enumerated() {
            guard let at = group.hub, let mark = group.group.hub else { continue }
            gc.opacity = litGroups.contains(index) ? 1 : Self.dimmed
            drawHub(&gc, mark, at: screen(at), radius: GraphGeometry.hubRadius * geometry.scale * zoom)
            gc.opacity = 1
        }
        for (placed, isLit) in zip(geometry.nodes, lit) {
            gc.opacity = isLit ? (placed.node.isAway ? 0.55 : 1) : Self.dimmed
            drawNode(&gc, placed.node, at: screen(placed.at), radius: placed.radius * zoom, isPicked: isDimming && placed.node.target == selection)
            gc.opacity = 1
        }
        drawNode(&gc, scene.center, at: hub, radius: scene.center.radius * geometry.scale * zoom, isPicked: false)
        drawTexts(&gc, geometry, lit: lit, litGroups: litGroups, dark: dark, screen: screen)
    }

    private func drawHub(_ gc: inout GraphicsContext, _ hub: GraphGroup.Hub, at p: CGPoint, radius r: CGFloat) {
        let box = CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)
        gc.fill(Path(ellipseIn: box.insetBy(dx: -3, dy: -3)), with: .color(Theme.canvas))
        switch hub {
        case .app(let app):
            if let icon = AppIconCache.icon(bundleID: app.bundleID, path: app.path) {
                gc.draw(Image(nsImage: icon), in: box.insetBy(dx: -2, dy: -2))
            } else {
                gc.fill(Path(roundedRect: box, cornerRadius: r * 0.5, style: .continuous), with: .color(Theme.tileColor(app.tileHex)))
                gc.draw(Text(app.letter).font(.system(size: r, weight: .semibold)).foregroundStyle(.white), at: p)
            }
        case .flag(let code):
            gc.stroke(Path(ellipseIn: box.insetBy(dx: -3, dy: -3)), with: .color(Theme.hairline), lineWidth: 1)
            if let flag = model.countryFlags.image(for: code) {
                let height = r * 1.15, width = height * flag.size.width / max(flag.size.height, 1)
                let place = CGRect(x: p.x - width / 2, y: p.y - height / 2, width: width, height: height)
                var clipped = gc
                clipped.clip(to: Path(roundedRect: place, cornerRadius: 2))
                clipped.draw(Image(nsImage: flag), in: place)
            } else {
                gc.draw(Text(code).font(.system(size: r * 0.8, weight: .semibold)), at: p)
            }
        case .symbol(let name, let color): drawTile(&gc, name, color, box)
        }
    }

    private func drawTile(_ gc: inout GraphicsContext, _ symbol: String, _ color: Color, _ box: CGRect) {
        let shape = Path(roundedRect: box, cornerRadius: box.width * 0.26, style: .continuous)
        gc.fill(shape, with: .color(Theme.canvas))
        gc.fill(shape, with: .linearGradient(Gradient(colors: [color.opacity(0.95), color.opacity(0.75)]), startPoint: CGPoint(x: box.midX, y: box.minY), endPoint: CGPoint(x: box.midX, y: box.maxY)))
        gc.stroke(shape, with: .color(.white.opacity(0.22)), lineWidth: 0.8)
        var image = gc.resolve(Image(systemName: symbol))
        image.shading = .color(.white)
        let room = box.width * 0.58, factor = min(room / max(image.size.width, 1), room / max(image.size.height, 1))
        let size = CGSize(width: image.size.width * factor, height: image.size.height * factor)
        gc.draw(image, in: CGRect(x: box.midX - size.width / 2, y: box.midY - size.height / 2, width: size.width, height: size.height))
    }

    private func drawNode(_ gc: inout GraphicsContext, _ node: GraphNode, at p: CGPoint, radius r: CGFloat, isPicked: Bool) {
        let box = CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)
        switch node.look {
        case .tile(let symbol):
            drawTile(&gc, symbol, node.color, box)
            if isPicked || node.isThisMac {
                gc.stroke(Path(roundedRect: box.insetBy(dx: -4, dy: -4), cornerRadius: r * 0.7, style: .continuous), with: .color(Theme.accent.opacity(isPicked ? 1 : 0.5)), lineWidth: isPicked ? 3 : 1.5)
            }
        case .disc:
            let disc = Path(ellipseIn: box)
            gc.fill(disc, with: .color(Theme.canvas))
            gc.fill(disc, with: .color(node.color.opacity(0.85)))
            gc.stroke(disc, with: .color(.white.opacity(0.25)), lineWidth: 0.8)
            if isPicked { gc.stroke(Path(ellipseIn: box.insetBy(dx: -4, dy: -4)), with: .color(Theme.accent), lineWidth: 3) }
        }
        let mark: Color? = node.isAlert && node.look != .disc ? Theme.denied : node.isSuspect ? Theme.attention : node.isNew ? Theme.accent : nil
        if let mark {
            let dot = CGRect(x: p.x + r * 0.72 - 4, y: p.y - r * 0.72 - 6, width: 9, height: 9)
            gc.fill(Path(ellipseIn: dot.insetBy(dx: -1.5, dy: -1.5)), with: .color(Theme.canvas))
            gc.fill(Path(ellipseIn: dot), with: .color(mark))
        }
    }


    private struct Caption {
        var lines: [(String, GraphDrawing.TextStyle)]
        var at: CGPoint
        var side: CGFloat = 0
        var symbol: String?
        var color = Color.secondary
        var opacity = 1.0
        var ground: Color?
    }

    private func drawTexts(_ gc: inout GraphicsContext, _ geometry: GraphGeometry, lit: [Bool], litGroups: Set<Int>, dark: Bool, screen: (CGPoint) -> CGPoint) {
        let zoom = viewport.zoom, longest = zoom * geometry.scale < 0.8 ? 18 : 24
        var captions: [(rank: Double, caption: Caption)] = []
        let hub = screen(geometry.center), below = scene.center.radius * geometry.scale * zoom + 14
        captions.append((.infinity, Caption(lines: [(scene.center.title, .name)], at: CGPoint(x: hub.x, y: hub.y + below))))
        if !scene.center.subtitle.isEmpty {
            captions.append((.infinity, Caption(lines: [(scene.center.subtitle, .badge)], at: CGPoint(x: hub.x, y: hub.y + below + 19), ground: Theme.accent)))
        }
        for (index, group) in geometry.groups.enumerated() where !group.group.standsAlone {
            captions.append((1e30, Caption(lines: [("\(GraphLabels.truncated(group.group.title))  \(group.group.count)", .group)], at: screen(group.label), side: group.labelSide,
                                           symbol: group.group.symbol, color: group.group.color, opacity: litGroups.contains(index) ? 1 : 0.35)))
        }
        for (placed, isLit) in zip(geometry.nodes, lit) {
            let node = placed.node, p = screen(placed.at)
            let isPicked = isDimming && node.target == selection
            let isTile = node.look != .disc
            var style = isTile ? GraphDrawing.TextStyle.name : .host
            if isPicked { style.ink = .onAccent; style.weight = .semibold }
            var lines = [(GraphLabels.truncated(node.title, to: longest), style)]
            if isTile, !node.subtitle.isEmpty { lines.append((node.subtitle, GraphDrawing.TextStyle(size: 10, weight: .regular, ink: node.isThisMac ? .accent : .secondary))) }
            let rank = isPicked ? 1e31 : (isLit ? 1e15 : 0) + (node.isThisMac ? 1e14 : node.isAlert ? 1e13 : 0) + node.share.rank
            captions.append((rank, Caption(lines: lines, at: CGPoint(x: p.x, y: p.y + placed.radius * zoom + 11), opacity: isLit ? (node.isAway ? 0.6 : 1) : Self.dimmed + 0.1,
                                           ground: isPicked ? Theme.accent : nil)))
        }
        let discs = zip(geometry.nodes, lit).filter(\.1).map { placed, _ in
            let p = screen(placed.at), r = placed.radius * zoom
            return CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)
        }
        var taken: [CGRect] = []
        for (_, caption) in captions.sorted(by: { $0.rank > $1.rank }) {
            let parts = caption.lines.map { drawing.text($0.0, $0.1, dark: dark) }
            let symbolRoom: CGFloat = caption.symbol == nil ? 0 : 20
            let width = (parts.map(\.size.width).max() ?? 0) + symbolRoom, height = parts.reduce(0) { $0 + $1.size.height }
            let x = caption.side == 0 ? caption.at.x - width / 2 : caption.side > 0 ? caption.at.x : caption.at.x - width
            let top = caption.at.y - (parts.first?.size.height ?? 0) / 2
            let box = CGRect(x: x, y: top, width: width, height: height)
            guard !taken.contains(where: { $0.intersects(box) }), caption.side != 0 || !discs.contains(where: { $0.intersects(box) }) else { continue }
            taken.append(box)
            gc.opacity = caption.opacity
            if caption.side == 0, caption.symbol == nil {
                let first = CGRect(x: x - 6, y: top - 1, width: width + 12, height: (caption.ground == nil ? height : parts[0].size.height) + 2)
                gc.fill(Path(roundedRect: first, cornerRadius: 6, style: .continuous), with: .color(caption.ground ?? Theme.canvas.opacity(0.72)))
            }
            if let symbol = caption.symbol {
                var image = gc.resolve(Image(systemName: symbol))
                image.shading = .color(caption.color)
                let factor = min(14 / max(image.size.width, 1), 14 / max(image.size.height, 1))
                let size = CGSize(width: image.size.width * factor, height: image.size.height * factor)
                gc.draw(image, in: CGRect(x: x + 7 - size.width / 2, y: caption.at.y - size.height / 2, width: size.width, height: size.height))
            }
            var y = top
            for part in parts {
                let left = x + symbolRoom + (caption.side == 0 ? (width - symbolRoom - part.size.width) / 2 : 0)
                gc.draw(part.image, in: CGRect(x: left, y: y, width: part.size.width, height: part.size.height))
                y += part.size.height
            }
            gc.opacity = 1
        }
    }


    private func drawMotion(_ gc: inout GraphicsContext, _ geometry: GraphGeometry, time: TimeInterval) {
        let center = geometry.center
        func screen(_ p: CGPoint) -> CGPoint { viewport.screenPoint(for: p, center: center) }
        for placed in geometry.nodes where isLit(placed, geometry) {
            let node = placed.node, end = screen(placed.at)
            if node.isAlert {
                let breath = CGFloat((sin(time * 2.6) + 1) / 2)
                let halo = placed.radius * viewport.zoom + 3 + 6 * breath
                gc.stroke(Path(ellipseIn: CGRect(x: end.x - halo, y: end.y - halo, width: halo * 2, height: halo * 2)), with: .color(Theme.denied.opacity(0.55 - 0.4 * breath)), lineWidth: 2)
            }
            guard node.isActive else { continue }
            let start = screen(geometry.groups[placed.group].hub ?? center), bend = screen(placed.bend)
            func point(_ t: CGFloat) -> CGPoint {
                let u = 1 - t
                return CGPoint(x: u * u * start.x + 2 * u * t * bend.x + t * t * end.x, y: u * u * start.y + 2 * u * t * bend.y + t * t * end.y)
            }
            for (bytes, isInwards) in [(node.share.sent, false), (node.share.received, true)] {
                let color = isInwards ? Theme.incoming : Theme.outgoing
                for t in GraphMotion.pulsePositions(count: GraphMotion.pulseCount(bytes: bytes), at: time, id: node.id + (isInwards ? "<" : ">")) {
                    for step in 0..<4 {
                        let at = t - CGFloat(step) * 0.025
                        guard at >= 0 else { break }
                        let p = point(isInwards ? 1 - at : at), r = 2.4 - CGFloat(step) * 0.45
                        gc.fill(Path(ellipseIn: CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)), with: .color(color.opacity(1 - Double(step) * 0.26)))
                    }
                }
            }
        }
    }
}
