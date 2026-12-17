import ENGFCore
import SwiftUI

struct GraphGeometry {
    struct Node {
        var node: GraphNode
        var group: Int
        var at: CGPoint
        var radius: CGFloat
        var bend: CGPoint
    }

    struct Group {
        var group: GraphGroup
        var sector: Path?
        var hub: CGPoint?
        var label: CGPoint
        var labelSide: CGFloat
    }

    static let hubRadius: CGFloat = 17
    private static let hostFootprint = CGSize(width: 118, height: 44), hostDepth: CGFloat = 62
    private static let deviceFootprint = CGSize(width: 128, height: 88), deviceDepth: CGFloat = 104
    private static let corner: CGFloat = 16
    private static let titleRoom: CGFloat = 165
    private static let mostScale: CGFloat = 1.2

    let center: CGPoint
    let scale: CGFloat
    let groups: [Group]
    let nodes: [Node]
    let rings: [CGSize]

    init(_ scene: GraphScene, size: CGSize) {
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        let hasHubs = scene.groups.contains { $0.hub != nil }
        let stretch = min(max(size.width / max(size.height, 1), 1), 1.5)
        let layout = GraphLayout(scene.groups.map { group in
            let isHosts = group.nodes.allSatisfy { $0.look == .disc }
            return GraphLayout.Group(nodes: group.nodes.count, side: group.side, footprint: isHosts ? Self.hostFootprint : Self.deviceFootprint, depth: isHosts ? Self.hostDepth : Self.deviceDepth)
        }, least: hasHubs ? 215 : 190, stretch: stretch)

        var scale = Self.mostScale
        func fit(_ point: CGPoint, _ room: CGSize) {
            if abs(point.x) > 1 { scale = min(scale, (size.width / 2 - room.width) / abs(point.x)) }
            if abs(point.y) > 1 { scale = min(scale, (size.height / 2 - room.height) / abs(point.y)) }
        }
        var labels: [(CGPoint, CGFloat)] = []
        for sector in layout.sectors {
            let at = layout.point(angle: sector.middle, radius: sector.outer + 18)
            let side: CGFloat = cos(sector.middle) > 0.35 ? 1 : cos(sector.middle) < -0.35 ? -1 : 0
            labels.append((at, side))
            fit(at, CGSize(width: side == 0 ? Self.titleRoom / 2 : Self.titleRoom, height: 14))
        }
        for point in layout.places.joined() { fit(point, CGSize(width: 60, height: 44)) }
        scale = max(scale, 0.1)
        self.scale = scale
        func placed(_ p: CGPoint) -> CGPoint { CGPoint(x: center.x + p.x * scale, y: center.y + p.y * scale) }

        var nodes: [Node] = []
        groups = scene.groups.indices.map { index in
            let group = scene.groups[index], sector = layout.sectors[index]
            let hub = group.hub == nil ? nil : layout.point(angle: sector.middle, radius: max(96, sector.inner * 0.58))
            let bend = layout.point(angle: sector.middle, radius: sector.inner * (hub == nil ? 0.62 : 0.86))
            for (node, at) in zip(group.nodes, layout.places[index]) {
                nodes.append(Node(node: node, group: index, at: placed(at), radius: node.radius * scale, bend: placed(bend)))
            }
            return Group(group: group, sector: group.standsAlone ? nil : Self.outline(sector, layout, placed, corner: Self.corner * scale),
                         hub: hub.map(placed), label: placed(labels[index].0), labelSide: labels[index].1)
        }
        self.nodes = nodes
        self.center = center
        let first = layout.sectors.filter { $0.inner > 0 }.map { $0.inner }.min() ?? 0
        rings = [0.5, 1, 1.5].map { CGSize(width: first * $0 * stretch * scale, height: first * $0 * scale) }
    }

    private static func outline(_ sector: GraphLayout.Sector, _ layout: GraphLayout, _ placed: (CGPoint) -> CGPoint, corner: CGFloat) -> Path {
        let steps = max(6, Int((sector.end - sector.start) / 0.05))
        let inset = min(0.04, (sector.end - sector.start) * 0.1)
        func arc(_ radius: CGFloat) -> [CGPoint] {
            (0...steps).map { placed(layout.point(angle: sector.start + inset + (sector.end - sector.start - inset * 2) * Double($0) / Double(steps), radius: radius)) }
        }
        var path = Path()
        path.addLines(arc(sector.outer - 10) + arc(sector.inner + 10).reversed())
        path.closeSubpath()
        let cg = path.cgPath
        return Path(cg.union(cg.copy(strokingWithWidth: corner * 2, lineCap: .round, lineJoin: .round, miterLimit: 1)))
    }


    func target(at point: CGPoint, zoom: CGFloat) -> GraphTarget? {
        let slack = 8 / zoom
        var best: (target: GraphTarget, gap: CGFloat)?
        func offer(_ target: GraphTarget, _ at: CGPoint, _ radius: CGFloat) {
            let gap = hypot(at.x - point.x, at.y - point.y) - radius
            if gap <= slack, gap < best?.gap ?? .infinity { best = (target, gap) }
        }
        for node in nodes { offer(node.node.target, node.at, node.radius) }
        for group in groups { if let hub = group.hub { offer(.group(group.group.id), hub, Self.hubRadius * scale) } }
        if let best { return best.target }
        return groups.first { $0.sector?.contains(point) == true }.map { .group($0.group.id) }
    }
}
