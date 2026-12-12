import Foundation
import CoreGraphics

public struct GraphItem: Sendable, Equatable, Hashable {
    public enum Lane: Sendable, Equatable, Hashable { case center, lan, remote }

    public var id: String
    public var lane: Lane
    public var weight: UInt64

    public init(id: String, lane: Lane, weight: UInt64 = 0) {
        self.id = id; self.lane = lane; self.weight = weight
    }
}

public struct GraphPlacement: Sendable, Equatable {
    public var item: GraphItem
    public var position: CGPoint
    public var radius: CGFloat
    public init(item: GraphItem, position: CGPoint, radius: CGFloat) {
        self.item = item; self.position = position; self.radius = radius
    }
}

public final class TrafficGraphLayout {
    public private(set) var alpha = 1.0
    private var size: CGSize
    private var items: [GraphItem] = []
    private var position: [String: CGPoint] = [:]
    private var slot: [String: Int] = [:]
    private var pinned: [String: CGPoint] = [:]
    private let alphaDecay = 0.94

    public init(size: CGSize) { self.size = size }

    public func pin(_ id: String, at point: CGPoint) {
        pinned[id] = point
        position[id] = point
    }

    public func setItems(_ newItems: [GraphItem]) {
        let changed = Set(newItems.map(\.id)) != Set(items.map(\.id))
        items = newItems
        if changed { assignSlots(); seed() }
    }

    public func resize(_ newSize: CGSize) {
        guard newSize != size else { return }
        size = newSize
        seed()
    }

    @discardableResult
    public func step() -> [GraphPlacement] {
        advance()
        return placements()
    }

    private func advance() {
        guard !items.isEmpty else { return }
        alpha = max(alpha * alphaDecay, 0.02)
        let anchors = anchorsByKey()
        let placed = items.compactMap { item -> (item: GraphItem, point: CGPoint)? in
            guard let p = position[item.id], let anchor = anchors[item.id] else { return nil }
            return (item, clamp(CGPoint(x: p.x + (anchor.x - p.x) * 0.10, y: p.y + (anchor.y - p.y) * 0.10)))
        }
        var points = placed.map(\.point)
        let radii = placed.map { radius(for: $0.item) }
        for _ in 0..<2 {
            for i in points.indices {
                var p = points[i]
                for j in points.indices where j != i {
                    let q = points[j]
                    let dx = p.x - q.x, dy = p.y - q.y
                    let minGap = radii[i] + radii[j] + 14
                    let squared = dx * dx + dy * dy
                    guard squared < minGap * minGap else { continue }
                    let coincident = squared < Self.coincidentSquared
                    let angle = Self.goldenAngle * Double(i + 1)
                    let ux = coincident ? CGFloat(cos(angle)) * Self.minDistance : dx
                    let uy = coincident ? CGFloat(sin(angle)) * Self.minDistance : dy
                    let distance = coincident ? Self.minDistance : max(squared.squareRoot(), Self.minDistance)
                    let push = (minGap - distance) / distance * 0.5
                    let shared = CGPoint(x: ux * push, y: uy * push)
                    points[j] = clamp(CGPoint(x: q.x - shared.x, y: q.y - shared.y))
                    p = CGPoint(x: p.x + shared.x, y: p.y + shared.y)
                }
                points[i] = clamp(p)
            }
        }
        var next = position
        for (entry, point) in zip(placed, points) { next[entry.item.id] = pinned[entry.item.id] ?? point }
        position = next
    }

    private static let minDistance: CGFloat = 0.01
    private static let coincidentSquared: CGFloat = 1e-12
    private static let goldenAngle = 2.399_963_229_728_653

    public static let settledAlpha = 0.03
    public static let maxSettleSteps = 300

    @discardableResult
    public func settle() -> [GraphPlacement] {
        var steps = 0
        while alpha > Self.settledAlpha, steps < Self.maxSettleSteps {
            advance()
            steps += 1
        }
        for _ in 0..<Self.finishingSteps { advance() }
        return placements()
    }

    private static let finishingSteps = 20

    public func placements() -> [GraphPlacement] {
        items.compactMap { item in
            position[item.id].map { GraphPlacement(item: item, position: $0, radius: radius(for: item)) }
        }
        .sorted { lhs, rhs in
            lhs.item.lane == rhs.item.lane ? lhs.item.weight > rhs.item.weight : lhs.item.lane.sortRank < rhs.item.lane.sortRank
        }
    }


    private func assignSlots() {
        var newSlot: [String: Int] = [:]
        for lane in [GraphItem.Lane.center, .lan, .remote] {
            let laneItems = items.filter { $0.lane == lane }
            let survivors = laneItems
                .filter { slot[$0.id] != nil }
                .sorted { (slot[$0.id] ?? 0, $0.id) < (slot[$1.id] ?? 0, $1.id) }
            let newcomers = laneItems
                .filter { slot[$0.id] == nil }
                .sorted { $0.weight != $1.weight ? $0.weight > $1.weight : $0.id < $1.id }
            for (index, item) in (survivors + newcomers).enumerated() { newSlot[item.id] = index }
        }
        slot = newSlot
    }

    private func seed() {
        let anchors = anchorsByKey()
        for item in items where position[item.id] == nil {
            position[item.id] = anchors[item.id]
        }
        position = position.filter { item in items.contains { $0.id == item.key } }
        alpha = max(alpha * 0.5, 0.5)
    }

    private func anchorsByKey() -> [String: CGPoint] {
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        var out: [String: CGPoint] = [:]
        let lan = items.filter { $0.lane == .lan }
        let remote = items.filter { $0.lane == .remote }
        let lanRadius = fitRadius(items: lan, base: min(size.width, size.height) * Self.lanBase)
        let remoteRadius = fitRadius(items: remote, base: min(size.width, size.height) * Self.remoteBase)
        for item in lan {
            out[item.id] = ringPoint(center, radius: lanRadius, index: slot[item.id] ?? 0, count: max(lan.count, 1))
        }
        for item in remote {
            out[item.id] = ringPoint(center, radius: remoteRadius, index: slot[item.id] ?? 0, count: max(remote.count, 1))
        }
        for item in items where item.lane == .center { out[item.id] = center }
        return out
    }

    private static let lanBase: CGFloat = 0.17
    private static let remoteBase: CGFloat = 0.40

    public func ringRadius(for lane: GraphItem.Lane) -> CGFloat {
        let base: CGFloat
        switch lane {
        case .center: return 0
        case .lan: base = Self.lanBase
        case .remote: base = Self.remoteBase
        }
        return fitRadius(items: items.filter { $0.lane == lane }, base: min(size.width, size.height) * base)
    }

    private func fitRadius(items ring: [GraphItem], base: CGFloat) -> CGFloat {
        let need = ring.reduce(CGFloat(0)) { $0 + radius(for: $1) * 2 + 14 } / (2 * .pi)
        let cap = min(size.width, size.height) / 2 - 34
        return min(max(base, need), max(cap, base))
    }

    private func ringPoint(_ center: CGPoint, radius: CGFloat, index: Int, count: Int) -> CGPoint {
        let angle = -Double.pi / 2 + 2 * Double.pi * Double(index) / Double(count)
        return CGPoint(x: center.x + radius * CGFloat(cos(angle)), y: center.y + radius * CGFloat(sin(angle)))
    }

    public func radius(for item: GraphItem) -> CGFloat {
        if item.lane == .center { return 22 }
        let magnitude = log10(Double(max(item.weight, 1)))
        return CGFloat(6 + min(max(magnitude - 3, 0), 7) * 2.3)
    }

    private func clamp(_ p: CGPoint) -> CGPoint {
        let margin: CGFloat = 34
        return CGPoint(x: min(max(p.x, margin), size.width - margin),
                       y: min(max(p.y, margin), size.height - margin))
    }
}

private extension GraphItem.Lane {
    var sortRank: Int { switch self { case .center: 0; case .lan: 1; case .remote: 2 } }
}
