import CoreGraphics
import Testing
@testable import ENGFCore

@Suite struct GraphLabelsTests {
    @Test func keepsTheFirstOfTwoOverlappingLabels() {
        let first = GraphLabels.box("example.com", below: CGPoint(x: 100, y: 100))
        let second = GraphLabels.box("example.org", below: CGPoint(x: 110, y: 102))
        let apart = GraphLabels.box("example.net", below: CGPoint(x: 400, y: 100))

        #expect(GraphLabels.fitting([("first", first), ("second", second), ("apart", apart)]) == ["first", "apart"])
    }

    @Test func shortensLongNames() {
        #expect(GraphLabels.truncated("a.example.com") == "a.example.com")
        #expect(GraphLabels.truncated(String(repeating: "a", count: 40)) == String(repeating: "a", count: 24) + "…")
    }

    @Test func nodeSizeStillGrowsAboveSomeMegabytes() {
        let layout = TrafficGraphLayout(size: CGSize(width: 800, height: 600))
        let radius = { (bytes: UInt64) in layout.radius(for: GraphItem(id: "a", lane: .remote, weight: bytes)) }

        #expect(radius(0) == 6)
        #expect(radius(1_000_000) < radius(100_000_000))
        #expect(radius(100_000_000) < radius(10_000_000_000))
        #expect(radius(.max) <= 22.2)
    }
}
