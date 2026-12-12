import SwiftUI
import ENGFCore

final class TrafficGraphDriver {
    private var layout: TrafficGraphLayout?
    private var layoutSize: CGSize = .zero
    private var lastItems: [GraphItem] = []
    private var lastSignature: [String] = []
    private var cached: [GraphPlacement] = []
    private var pins: [String: CGPoint] = [:]
    private static var pins: [String: CGPoint] = [:]

    func pin(_ id: String, at point: CGPoint) {
        guard layoutSize.width > 0, layoutSize.height > 0 else { return }
        Self.pins[id] = CGPoint(x: point.x / layoutSize.width, y: point.y / layoutSize.height)
    }

    func unpinAll() {
        Self.pins = [:]
        layout = nil
    }

    func placements(for items: [GraphItem], size: CGSize) -> [GraphPlacement] {
        if layout == nil || size != layoutSize {
            layout = TrafficGraphLayout(size: size)
            layoutSize = size
            lastSignature = []
            lastItems = []
        }
        guard let layout else { return [] }
        if items == lastItems, pins == Self.pins { return cached }
        pins = Self.pins
        lastItems = items
        layout.setItems(items)
        for (id, point) in pins { layout.pin(id, at: CGPoint(x: point.x * size.width, y: point.y * size.height)) }
        let signature = items.map { "\($0.id):\($0.lane)" }
        if signature != lastSignature {
            lastSignature = signature
            cached = layout.settle()
        } else {
            cached = layout.placements()
        }
        cached = cached.map { placement in
            guard let pin = pins[placement.item.id] else { return placement }
            var moved = placement
            moved.position = CGPoint(x: pin.x * size.width, y: pin.y * size.height)
            return moved
        }
        return cached
    }

    var lanRingRadius: CGFloat { layout?.ringRadius(for: .lan) ?? 0 }

    private var labelImages: [String: Image] = [:]

    func labelImage(_ text: String, lan: Bool, dark: Bool) -> Image {
        let key = text + (lan ? "\u{0}lan" : "") + (dark ? "\u{0}dark" : "\u{0}light")
        if let cached = labelImages[key] { return cached }
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 11, weight: .regular),
            .foregroundColor: lan ? TrafficGraphStage.lanNSGray : NSColor.labelColor,
        ]
        let attributed = NSAttributedString(string: text, attributes: attrs)
        let textSize = attributed.size()
        let scale = 2.0
        let nsImage = NSImage(size: NSSize(width: ceil(textSize.width), height: ceil(textSize.height)))
        if let rep = NSBitmapImageRep(bitmapDataPlanes: nil,
                                      pixelsWide: max(1, Int(ceil(textSize.width * scale))),
                                      pixelsHigh: max(1, Int(ceil(textSize.height * scale))),
                                      bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                      colorSpaceName: .calibratedRGB, bytesPerRow: 0, bitsPerPixel: 0) {
            rep.size = NSSize(width: textSize.width, height: textSize.height)
            let appearance = NSAppearance(named: dark ? .darkAqua : .aqua) ?? NSAppearance.currentDrawing()
            appearance.performAsCurrentDrawingAppearance {
                NSGraphicsContext.saveGraphicsState()
                NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
                attributed.draw(at: .zero)
                NSGraphicsContext.restoreGraphicsState()
            }
            nsImage.addRepresentation(rep)
        }
        if labelImages.count > 400 { labelImages.removeAll() }
        let image = Image(nsImage: nsImage)
        labelImages[key] = image
        return image
    }
}

struct GraphDrawInfo: Equatable {
    var label: String
    var fill: Color
    var edgeColor: Color
    var edgeWidth: CGFloat
    var markColor: Color?
    var pulsesOut = 0
    var pulsesIn = 0
    var isAlert = false
}

struct TrafficGraphCanvas: View {
    let items: [GraphItem]
    let infoByID: [String: GraphDrawInfo]
    @Binding var selectedID: String?
    var insets = EdgeInsets()

    @State private var driver = TrafficGraphDriver()
    @State private var viewport = GraphViewport()
    @State private var lastDrag: CGSize = .zero
    @State private var draggedNode: String?
    @State private var isDragging = false
    @State private var pinRevision = 0
    @State private var lastMagnify: CGFloat = 1
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.controlActiveState) private var activeState
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private static let labelZoomThreshold: CGFloat = 0.75
    private static let minLabeledRadius: CGFloat = 12
    private static let framesPerSecond: Double = 20

    private var isMoving: Bool { !reduceMotion && activeState != .inactive }

    private func freeSize(_ size: CGSize) -> CGSize {
        CGSize(width: max(1, size.width - insets.leading - insets.trailing), height: max(1, size.height - insets.top - insets.bottom))
    }

    var body: some View {
        GeometryReader { geo in
            let free = freeSize(geo.size)
            let center = CGPoint(x: free.width / 2, y: free.height / 2)
            let viewport = viewport
            let dark = colorScheme == .dark
            let _ = pinRevision
            let local = { (p: CGPoint) in CGPoint(x: p.x - insets.leading, y: p.y - insets.top) }
            TimelineView(.animation(minimumInterval: 1 / Self.framesPerSecond, paused: !isMoving)) { context in
                Canvas { gc, _ in
                    gc.translateBy(x: insets.leading, y: insets.top)
                    draw(in: &gc, size: free, viewport: viewport, dark: dark,
                         time: isMoving ? context.date.timeIntervalSinceReferenceDate : 0)
                }
            }
            .contentShape(Rectangle())
            .gesture(SpatialTapGesture().onEnded { value in
                selectedID = hit(at: local(value.location), size: free)
            })
            .gesture(DragGesture(minimumDistance: 4).onChanged { value in
                if !isDragging {
                    isDragging = true
                    let node = hit(at: local(value.startLocation), size: free)
                    draggedNode = node == TrafficGraphStage.localID ? nil : node
                }
                if let draggedNode {
                    driver.pin(draggedNode, at: self.viewport.layoutPoint(for: local(value.location), center: center))
                    pinRevision &+= 1
                }
                let delta = CGSize(width: value.translation.width - lastDrag.width,
                                   height: value.translation.height - lastDrag.height)
                if draggedNode == nil { self.viewport = self.viewport.panned(by: delta) }
                lastDrag = value.translation
            }.onEnded { _ in lastDrag = .zero; draggedNode = nil; isDragging = false })
            .gesture(MagnifyGesture().onChanged { value in
                self.viewport = self.viewport.zoomed(by: value.magnification / lastMagnify,
                                                     about: local(value.startLocation), center: center)
                lastMagnify = value.magnification
            }.onEnded { _ in lastMagnify = 1 })
            .scrollWheelZoom { factor, location in
                self.viewport = self.viewport.zoomed(by: factor, about: local(location), center: center)
            }
            .overlay(alignment: .bottomTrailing) { zoomControls(center: center) }
        }
    }

    private func zoomControls(center: CGPoint) -> some View {
        HStack(spacing: 4) {
            Button { viewport = viewport.zoomed(by: 1.25, about: center, center: center) } label: {
                Image(systemName: "plus.magnifyingglass")
            }
            .help("Zoom in")
            Button { viewport = viewport.zoomed(by: 0.8, about: center, center: center) } label: {
                Image(systemName: "minus.magnifyingglass")
            }
            .help("Zoom out")
            Button { viewport = GraphViewport(); driver.unpinAll(); pinRevision &+= 1 } label: { Image(systemName: "arrow.counterclockwise") }
                .help("Reset zoom, position and moved nodes")
        }
        .buttonStyle(.borderless)
        .padding(Theme.Spacing.s)
        .floatingGlass()
        .padding(Theme.Spacing.m)
    }

    private func hit(at point: CGPoint, size: CGSize) -> String? {
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        return Self.hitTest(point, placements: driver.placements(for: items, size: size), viewport: viewport, center: center)
    }

    static let hitTolerance: CGFloat = 8

    static func hitTest(_ point: CGPoint, placements: [GraphPlacement], viewport: GraphViewport, center: CGPoint,
                        tolerance: CGFloat = hitTolerance) -> String? {
        let layoutPoint = viewport.layoutPoint(for: point, center: center)
        let slack = tolerance / viewport.zoom
        var best: (id: String, gap: CGFloat)?
        for placement in placements {
            let distance = hypot(placement.position.x - layoutPoint.x, placement.position.y - layoutPoint.y)
            let gap = distance - placement.radius
            guard gap <= slack else { continue }
            if best.map({ gap < $0.gap }) ?? true { best = (placement.item.id, gap) }
        }
        return best?.id
    }

    private func draw(in gc: inout GraphicsContext, size: CGSize, viewport: GraphViewport, dark: Bool, time: TimeInterval) {
        let placements = driver.placements(for: items, size: size)
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        let hub = viewport.screenPoint(for: center, center: center)
        let zoom = viewport.zoom

        let inner = (driver.lanRingRadius + 26) * zoom
        gc.stroke(Circle().path(in: CGRect(x: hub.x - inner, y: hub.y - inner, width: inner * 2, height: inner * 2)),
                  with: .color(TrafficGraphStage.lanGray.opacity(0.5)),
                  style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
        gc.draw(driver.labelImage("Local network", lan: true, dark: dark), at: CGPoint(x: hub.x, y: hub.y - inner - 8))

        func drawn(_ placement: GraphPlacement) -> CGPoint {
            let p = viewport.screenPoint(for: placement.position, center: center)
            guard time > 0, placement.item.lane != .center else { return p }
            let drift = GraphMotion.drift(placement.item.id, at: time)
            return CGPoint(x: p.x + drift.width, y: p.y + drift.height)
        }

        for placement in placements where placement.item.lane != .center {
            guard let info = infoByID[placement.item.id] else { continue }
            var line = Path()
            line.move(to: hub)
            let end = drawn(placement)
            line.addLine(to: end)
            gc.stroke(line, with: .color(info.edgeColor), lineWidth: info.edgeWidth)
            guard time > 0 else { continue }
            for (count, inwards) in [(info.pulsesOut, false), (info.pulsesIn, true)] {
                for t in GraphMotion.pulsePositions(count: count, at: time, id: placement.item.id + (inwards ? "<" : ">")) {
                    let at = inwards ? 1 - t : t
                    let dot = CGPoint(x: hub.x + (end.x - hub.x) * at, y: hub.y + (end.y - hub.y) * at)
                    gc.fill(Circle().path(in: CGRect(x: dot.x - 2, y: dot.y - 2, width: 4, height: 4)),
                            with: .color(inwards ? Theme.incoming : Theme.outgoing))
                }
            }
        }

        for placement in placements {
            let info = infoByID[placement.item.id]
            let p = drawn(placement)
            let r = placement.radius * zoom
            if info?.isAlert == true {
                let breath = time > 0 ? CGFloat((sin(time * 2.6) + 1) / 2) : 0.5
                let halo = r + 4 + 5 * breath
                gc.fill(Circle().path(in: CGRect(x: p.x - halo, y: p.y - halo, width: halo * 2, height: halo * 2)),
                        with: .color(Theme.denied.opacity(0.28 - 0.18 * breath)))
            }
            let fill: Color = switch placement.item.lane {
            case .center: Theme.accent
            case .lan: TrafficGraphStage.lanGray.opacity(0.75)
            case .remote: info?.fill ?? TrafficGraphStage.lanGray
            }
            gc.fill(Circle().path(in: CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)), with: .color(fill))
            if selectedID == placement.item.id {
                gc.stroke(Circle().path(in: CGRect(x: p.x - r - 3, y: p.y - r - 3, width: r * 2 + 6, height: r * 2 + 6)),
                          with: .color(Theme.accent), lineWidth: 1.5)
            }
            if let mark = info?.markColor {
                gc.fill(Circle().path(in: CGRect(x: p.x + r - 4, y: p.y - r - 2, width: 7, height: 7)), with: .color(mark))
            }
        }

        let labelled = placements
            .filter { placement in
                placement.item.lane == .center || zoom >= Self.labelZoomThreshold
                    || placement.radius * zoom >= Self.minLabeledRadius || selectedID == placement.item.id
            }
            .map { placement -> (placement: GraphPlacement, text: String, priority: Int) in
                let id = placement.item.id
                let text = id == TrafficGraphStage.localID ? "This Mac" : GraphLabels.truncated(infoByID[id]?.label ?? id)
                let priority = placement.item.lane == .center ? 0 : selectedID == id ? 1 : infoByID[id]?.isAlert == true ? 2 : 3
                return (placement, text, priority)
            }
            .sorted { $0.priority != $1.priority ? $0.priority < $1.priority : $0.placement.item.weight > $1.placement.item.weight }
        let boxes = labelled.map { entry in
            let p = viewport.screenPoint(for: entry.placement.position, center: center)
            return (id: entry.placement.item.id,
                    box: GraphLabels.box(entry.text, below: CGPoint(x: p.x, y: p.y + entry.placement.radius * zoom)))
        }
        let visible = GraphLabels.fitting(boxes)
        for entry in labelled where visible.contains(entry.placement.item.id) {
            let p = drawn(entry.placement)
            gc.draw(driver.labelImage(entry.text, lan: entry.placement.item.lane == .lan, dark: dark),
                    at: CGPoint(x: p.x, y: p.y + entry.placement.radius * zoom + GraphLabels.offset))
        }
    }
}
