import CoreGraphics
import ENGFRust
import Foundation

public struct GraphLayout: Sendable, Equatable {
    public struct Group: Sendable, Equatable {
        public enum Side: UInt32, Sendable { case anywhere, left, right }

        public var nodes: Int
        public var side: Side
        public var footprint: CGSize
        public var depth: CGFloat

        public init(nodes: Int, side: Side = .anywhere, footprint: CGSize, depth: CGFloat) {
            self.nodes = nodes; self.side = side; self.footprint = footprint; self.depth = depth
        }
    }

    public struct Sector: Sendable, Equatable {
        public var start: Double, end: Double, inner: CGFloat, outer: CGFloat
        public var middle: Double { (start + end) / 2 }
    }

    public let stretch: CGFloat
    public let sectors: [Sector]
    public let places: [[CGPoint]]

    public init(_ groups: [Group], least: CGFloat, stretch: CGFloat) {
        let raw = groups.map {
            EngfGraphGroup(nodes: UInt32(clamping: $0.nodes), side: $0.side.rawValue, width: $0.footprint.width, height: $0.footprint.height, depth: $0.depth)
        }
        let total = groups.reduce(0) { $0 + max(0, $1.nodes) }
        var sectors = [EngfGraphSector](repeating: EngfGraphSector(), count: raw.count)
        var points = [EngfGraphPlace](repeating: EngfGraphPlace(), count: total)
        _ = engf_graph_layout(raw, raw.count, least, stretch, &sectors, &points, total)
        self.stretch = stretch
        self.sectors = sectors.map { Sector(start: $0.start, end: $0.end, inner: $0.inner, outer: $0.outer) }
        var rest = points[...]
        places = groups.map { group in
            defer { rest = rest.dropFirst(max(0, group.nodes)) }
            return rest.prefix(max(0, group.nodes)).map { CGPoint(x: $0.x, y: $0.y) }
        }
    }

    public func point(angle: Double, radius: CGFloat) -> CGPoint {
        CGPoint(x: cos(angle) * radius * stretch, y: sin(angle) * radius)
    }
}
