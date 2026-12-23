import ENGFCore
import SwiftUI

enum GraphEmphasis {
    static func isDimming(_ selection: GraphTarget?) -> Bool {
        switch selection { case .host, .device, .group: true; default: false }
    }

    static func lit(_ geometry: GraphGeometry, selection: GraphTarget?) -> [Bool] {
        guard isDimming(selection), let selection else { return geometry.nodes.map { _ in true } }
        return geometry.nodes.map { placed in
            if case .group(let id) = selection { return geometry.groups[placed.group].group.id == id }
            return placed.node.target == selection
        }
    }
}

struct GraphPicture: View, @MainActor Equatable {
    let scene: GraphScene
    let geometry: GraphGeometry
    let size: CGSize
    let zoom: CGFloat
    let selection: GraphTarget?
    let insets: EdgeInsets
    let isDark: Bool
    let drawing: GraphDrawing

    static let dimmed = 0.22

    static func == (a: Self, b: Self) -> Bool {
        a.scene == b.scene && a.size == b.size && a.zoom == b.zoom && a.selection == b.selection && a.insets == b.insets && a.isDark == b.isDark
    }

    private var isDimming: Bool { GraphEmphasis.isDimming(selection) }
    private var viewport: GraphViewport { GraphViewport(zoom: zoom) }

    private func screen(_ p: CGPoint) -> CGPoint { viewport.screenPoint(for: p, center: geometry.center) }

    private var transform: CGAffineTransform {
        let center = geometry.center, hub = screen(center)
        return CGAffineTransform(translationX: hub.x, y: hub.y).scaledBy(x: zoom, y: zoom).translatedBy(x: -center.x, y: -center.y)
    }

    var body: some View {
        let lit = GraphEmphasis.lit(geometry, selection: selection)
        let litGroups = Set(zip(geometry.nodes, lit).filter(\.1).map(\.0.group))
        let hub = screen(geometry.center)
        ZStack(alignment: .topLeading) {
            backdrop(hub: hub)
            sectors(litGroups)
            groupLines(litGroups)
            nodeLines(lit)
            ForEach(geometry.groups.indices, id: \.self) { index in
                let group = geometry.groups[index]
                if let at = group.hub, let mark = group.group.hub {
                    GraphHubMark(hub: mark, radius: GraphGeometry.hubRadius * geometry.scale * zoom)
                        .position(screen(at))
                        .opacity(litGroups.contains(index) ? 1 : Self.dimmed)
                }
            }
            ForEach(geometry.nodes.indices, id: \.self) { index in
                let placed = geometry.nodes[index]
                GraphNodeMark(node: placed.node, radius: placed.radius * zoom, isPicked: isDimming && placed.node.target == selection)
                    .position(screen(placed.at))
                    .opacity(lit[index] ? (placed.node.isAway ? 0.55 : 1) : Self.dimmed)
            }
            GraphNodeMark(node: scene.center, radius: scene.center.radius * geometry.scale * zoom, isPicked: false).position(hub)
            ForEach(captions(lit: lit, litGroups: litGroups)) { GraphCaptionView(caption: $0) }
        }
        .frame(width: size.width, height: size.height, alignment: .topLeading)
        .offset(x: insets.leading, y: insets.top)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }


    @ViewBuilder private func backdrop(hub: CGPoint) -> some View {
        if let outer = geometry.rings.last, outer.width > 0 {
            Ellipse()
                .fill(EllipticalGradient(colors: [scene.center.color.opacity(isDark ? 0.16 : 0.10), .clear], center: .center, startRadiusFraction: 0, endRadiusFraction: 0.5))
                .frame(width: outer.width * 2 * zoom, height: outer.height * 2 * zoom)
                .position(hub)
            Path { path in
                for ring in geometry.rings {
                    path.addEllipse(in: CGRect(x: hub.x - ring.width * zoom, y: hub.y - ring.height * zoom, width: ring.width * 2 * zoom, height: ring.height * 2 * zoom))
                }
            }
            .stroke(Color.secondary.opacity(0.12), style: StrokeStyle(lineWidth: 1, dash: [3, 5]))
        }
    }

    private func sectors(_ litGroups: Set<Int>) -> some View {
        ForEach(geometry.groups.indices, id: \.self) { index in
            let group = geometry.groups[index]
            if let sector = group.sector?.applying(transform) {
                let strength = litGroups.contains(index) ? 1 : 0.4
                sector.fill(group.group.color.opacity((isDark ? 0.14 : 0.10) * strength))
                sector.stroke(group.group.color.opacity(0.28 * strength), lineWidth: selection == .group(group.group.id) ? 2 : 1)
            }
        }
    }

    private func groupLines(_ litGroups: Set<Int>) -> some View {
        ForEach(geometry.groups.indices, id: \.self) { index in
            let group = geometry.groups[index]
            if let at = group.hub {
                let isLit = litGroups.contains(index), isActive = group.group.isActive
                let color = isDimming && isLit ? Theme.accent : isActive ? Theme.allowed : Color.secondary
                Path { $0.move(to: geometry.center); $0.addLine(to: at) }.applying(transform)
                    .stroke(color.opacity(isLit ? (isDimming || isActive ? 0.75 : 0.35) : 0.1), lineWidth: isDimming && isLit ? 2.5 : isActive ? 2 : 1.2)
            }
        }
    }

    private func nodeLines(_ lit: [Bool]) -> some View {
        ForEach(geometry.nodes.indices, id: \.self) { index in
            let placed = geometry.nodes[index], node = placed.node, isLit = lit[index]
            let start = geometry.groups[placed.group].hub ?? geometry.center
            let path = Path { $0.move(to: start); $0.addQuadCurve(to: placed.at, control: placed.bend) }.applying(transform)
            let isPicked = isDimming && isLit
            let color = isPicked ? Theme.accent : node.isAlert ? Theme.denied : node.isActive ? Theme.allowed : node.look == .disc ? Color.secondary : node.color
            if isPicked { path.stroke(Theme.accent.opacity(0.25), style: StrokeStyle(lineWidth: 7, lineCap: .round)) }
            path.stroke(color.opacity(isLit ? (isPicked ? 0.95 : node.isActive || node.isAlert ? 0.6 : 0.35) : 0.08),
                        style: StrokeStyle(lineWidth: isPicked ? 2.5 : node.isActive ? 1.8 : 1, lineCap: .round, dash: node.isAway ? [4, 5] : []))
        }
    }


    private func captions(lit: [Bool], litGroups: Set<Int>) -> [GraphCaption] {
        let longest = zoom * geometry.scale < 0.8 ? 18 : 24
        var wanted: [(rank: Double, caption: GraphCaption.Wish)] = []
        let hub = screen(geometry.center), below = scene.center.radius * geometry.scale * zoom + 14
        wanted.append((.infinity, .init(lines: [(scene.center.title, .name)], at: CGPoint(x: hub.x, y: hub.y + below))))
        if !scene.center.subtitle.isEmpty {
            wanted.append((.infinity, .init(lines: [(scene.center.subtitle, .badge)], at: CGPoint(x: hub.x, y: hub.y + below + 19), ground: Theme.accent)))
        }
        for (index, group) in geometry.groups.enumerated() where !group.group.standsAlone {
            wanted.append((1e30, .init(lines: [("\(GraphLabels.truncated(group.group.title))  \(group.group.count)", .group)], at: screen(group.label), side: group.labelSide,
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
            wanted.append((rank, .init(lines: lines, at: CGPoint(x: p.x, y: p.y + placed.radius * zoom + 11), opacity: isLit ? (node.isAway ? 0.6 : 1) : Self.dimmed + 0.1,
                                       ground: isPicked ? Theme.accent : nil)))
        }
        let discs = zip(geometry.nodes, lit).filter(\.1).map { placed, _ in
            let p = screen(placed.at), r = placed.radius * zoom
            return CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)
        }
        var taken: [CGRect] = [], placed: [GraphCaption] = []
        for (_, wish) in wanted.sorted(by: { $0.rank > $1.rank }) {
            let caption = GraphCaption(wish, parts: wish.lines.map { drawing.text($0.0, $0.1, dark: isDark) }, id: placed.count)
            guard !taken.contains(where: { $0.intersects(caption.box) }), wish.side != 0 || !discs.contains(where: { $0.intersects(caption.box) }) else { continue }
            taken.append(caption.box)
            placed.append(caption)
        }
        return placed
    }
}

struct GraphCaption: Identifiable {
    struct Wish {
        var lines: [(String, GraphDrawing.TextStyle)]
        var at: CGPoint
        var side: CGFloat = 0
        var symbol: String?
        var color = Color.secondary
        var opacity = 1.0
        var ground: Color?
    }

    let id: Int
    let wish: Wish
    let parts: [(image: Image, size: CGSize)]
    let box: CGRect
    static let symbolRoom: CGFloat = 20

    init(_ wish: Wish, parts: [(image: Image, size: CGSize)], id: Int) {
        let symbolRoom = wish.symbol == nil ? 0 : Self.symbolRoom
        let width = (parts.map(\.size.width).max() ?? 0) + symbolRoom, height = parts.reduce(0) { $0 + $1.size.height }
        let x = wish.side == 0 ? wish.at.x - width / 2 : wish.side > 0 ? wish.at.x : wish.at.x - width
        let top = wish.at.y - (parts.first?.size.height ?? 0) / 2
        self.id = id
        self.wish = wish
        self.parts = parts
        box = CGRect(x: x, y: top, width: width, height: height)
    }

    var ground: CGRect? {
        guard wish.side == 0, wish.symbol == nil else { return nil }
        return CGRect(x: box.minX - 6, y: box.minY - 1, width: box.width + 12, height: (wish.ground == nil ? box.height : parts[0].size.height) + 2)
    }
}

private struct GraphCaptionView: View {
    let caption: GraphCaption

    var body: some View {
        let wish = caption.wish, box = caption.box
        let symbolRoom = wish.symbol == nil ? 0 : GraphCaption.symbolRoom
        ZStack(alignment: .topLeading) {
            if let ground = caption.ground {
                RoundedRectangle(cornerRadius: 6, style: .continuous).fill(wish.ground ?? Theme.canvas.opacity(0.72))
                    .frame(width: ground.width, height: ground.height).position(x: ground.midX, y: ground.midY)
            }
            if let symbol = wish.symbol {
                Image(systemName: symbol).resizable().scaledToFit().foregroundStyle(wish.color)
                    .frame(width: 14, height: 14).position(x: box.minX + 7, y: wish.at.y)
            }
            ForEach(caption.parts.indices, id: \.self) { index in
                let part = caption.parts[index]
                let top = box.minY + caption.parts.prefix(index).reduce(0) { $0 + $1.size.height }
                let left = box.minX + symbolRoom + (wish.side == 0 ? (box.width - symbolRoom - part.size.width) / 2 : 0)
                part.image.resizable().frame(width: part.size.width, height: part.size.height)
                    .position(x: left + part.size.width / 2, y: top + part.size.height / 2)
            }
        }
        .opacity(wish.opacity)
    }
}


private struct GraphTile: View {
    let symbol: String
    let color: Color
    let side: CGFloat

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: side * 0.26, style: .continuous)
        ZStack {
            shape.fill(Theme.canvas)
            shape.fill(LinearGradient(colors: [color.opacity(0.95), color.opacity(0.75)], startPoint: .top, endPoint: .bottom))
            shape.stroke(.white.opacity(0.22), lineWidth: 0.8)
            Image(systemName: symbol).resizable().scaledToFit().foregroundStyle(.white).frame(width: side * 0.58, height: side * 0.58)
        }
        .frame(width: side, height: side)
    }
}

struct GraphNodeMark: View {
    let node: GraphNode
    let radius: CGFloat
    let isPicked: Bool

    var body: some View {
        let r = radius
        ZStack {
            switch node.look {
            case .tile(let symbol):
                GraphTile(symbol: symbol, color: node.color, side: r * 2)
                if isPicked || node.isThisMac {
                    RoundedRectangle(cornerRadius: r * 0.7, style: .continuous)
                        .stroke(Theme.accent.opacity(isPicked ? 1 : 0.5), lineWidth: isPicked ? 3 : 1.5)
                        .frame(width: r * 2 + 8, height: r * 2 + 8)
                }
            case .disc:
                Circle().fill(Theme.canvas).frame(width: r * 2, height: r * 2)
                Circle().fill(node.color.opacity(0.85)).frame(width: r * 2, height: r * 2)
                Circle().stroke(.white.opacity(0.25), lineWidth: 0.8).frame(width: r * 2, height: r * 2)
                if isPicked { Circle().stroke(Theme.accent, lineWidth: 3).frame(width: r * 2 + 8, height: r * 2 + 8) }
            }
            if let mark = node.isAlert && node.look != .disc ? Theme.denied : node.isSuspect ? Theme.attention : node.isNew ? Theme.accent : nil {
                ZStack {
                    Circle().fill(Theme.canvas).frame(width: 12, height: 12)
                    Circle().fill(mark).frame(width: 9, height: 9)
                }
                .offset(x: r * 0.72 + 0.5, y: -r * 0.72 - 1.5)
            }
        }
        .frame(width: r * 2, height: r * 2)
    }
}

private struct GraphHubMark: View {
    let hub: GraphGroup.Hub
    let radius: CGFloat
    @Environment(AppModel.self) private var model

    var body: some View {
        let r = radius
        ZStack {
            Circle().fill(Theme.canvas).frame(width: r * 2 + 6, height: r * 2 + 6)
            switch hub {
            case .app(let app):
                if let icon = AppIconCache.icon(bundleID: app.bundleID, path: app.path) {
                    Image(nsImage: icon).resizable().frame(width: r * 2 + 4, height: r * 2 + 4)
                } else {
                    RoundedRectangle(cornerRadius: r * 0.5, style: .continuous).fill(Theme.tileColor(app.tileHex)).frame(width: r * 2, height: r * 2)
                    Text(app.letter).font(.system(size: r, weight: .semibold)).foregroundStyle(.white)
                }
            case .flag(let code):
                Circle().stroke(Theme.hairline, lineWidth: 1).frame(width: r * 2 + 6, height: r * 2 + 6)
                if let flag = model.countryFlags.image(for: code) {
                    let height = r * 1.15, width = height * flag.size.width / max(flag.size.height, 1)
                    Image(nsImage: flag).resizable().frame(width: width, height: height).clipShape(RoundedRectangle(cornerRadius: 2))
                } else {
                    Text(code).font(.system(size: r * 0.8, weight: .semibold))
                }
            case .symbol(let name, let color): GraphTile(symbol: name, color: color, side: r * 2)
            }
        }
        .frame(width: r * 2, height: r * 2)
    }
}
