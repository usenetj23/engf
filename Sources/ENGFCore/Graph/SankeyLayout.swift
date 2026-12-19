import ENGFRust
import Foundation

public struct SankeyLayout: Sendable, Equatable {
    public struct Flow: Sendable, Equatable {
        public var bytes: UInt64
        public var first: Int, second: Int, third: Int

        public init(bytes: UInt64, first: Int, second: Int, third: Int) {
            self.bytes = bytes; self.first = first; self.second = second; self.third = third
        }
    }

    public struct Node: Sendable, Equatable, Identifiable {
        public var column: Int
        public var key: Int?
        public var bytes: UInt64
        public var top: Double
        public var height: Double
        public var id: Int { column * 1_000_000 + (key ?? 999_999) }
    }

    public struct Link: Sendable, Equatable {
        public var from: Int, to: Int
        public var bytes: UInt64
        public var start: ClosedRange<Double>, end: ClosedRange<Double>
    }

    public private(set) var nodes: [Node] = []
    public private(set) var links: [Link] = []

    public init(_ flows: [Flow], limits: (Int, Int, Int), height: Double, gap: Double, least: Double) {
        let raw = flows.map { EngfSankeyFlow(bytes: $0.bytes, keys: (UInt32(clamping: $0.first), UInt32(clamping: $0.second), UInt32(clamping: $0.third)), reserved: 0) }
        let frame = EngfSankeyFrame(limits: (UInt32(clamping: limits.0), UInt32(clamping: limits.1), UInt32(clamping: limits.2)), reserved: 0, height: height, gap: gap, least: least)
        let (a, b, c) = (max(0, limits.0) + 1, max(0, limits.1) + 1, max(0, limits.2) + 1)
        var rawNodes = [EngfSankeyNode](repeating: EngfSankeyNode(), count: a + b + c)
        var rawLinks = [EngfSankeyLink](repeating: EngfSankeyLink(), count: a * b + b * c)
        var found = [0, 0]
        engf_sankey(raw, raw.count, frame, &rawNodes, rawNodes.count, &rawLinks, rawLinks.count, &found)
        nodes = rawNodes.prefix(found[0]).map {
            Node(column: Int($0.column), key: $0.key == .max ? nil : Int($0.key), bytes: $0.bytes, top: $0.top, height: $0.height)
        }
        links = rawLinks.prefix(found[1]).map {
            Link(from: Int($0.from), to: Int($0.to), bytes: $0.bytes, start: $0.start.0...max($0.start.0, $0.start.1), end: $0.end.0...max($0.end.0, $0.end.1))
        }
    }
}
