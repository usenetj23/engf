import Foundation
import CoreGraphics
import Testing
@testable import ENGFCore

struct GraphMotionTests {
    private let items = [GraphItem(id: "me", lane: .center, weight: 10), GraphItem(id: "a", lane: .remote, weight: 5),
                         GraphItem(id: "b", lane: .remote, weight: 5)]

    @Test func aPinnedNodeStaysWhereItWasPut() throws {
        let layout = TrafficGraphLayout(size: CGSize(width: 800, height: 600))
        layout.setItems(items)
        layout.settle()
        layout.pin("a", at: CGPoint(x: 100, y: 120))
        layout.setItems(items + [GraphItem(id: "c", lane: .remote, weight: 900)])
        let a = try #require(layout.settle().first { $0.item.id == "a" })
        #expect(a.position == CGPoint(x: 100, y: 120))
    }

    @Test func driftIsSmallAndTheSameForTheSameTime() {
        for t in stride(from: 0.0, to: 60, by: 1.7) {
            let d = GraphMotion.drift("example.com", at: t)
            #expect(abs(d.width) <= GraphMotion.driftAmplitude && abs(d.height) <= GraphMotion.driftAmplitude)
            #expect(d == GraphMotion.drift("example.com", at: t))
        }
        #expect(GraphMotion.drift("a", at: 3) != GraphMotion.drift("b", at: 3))
    }

    @Test func pulsesFollowTheVolume() {
        #expect(GraphMotion.pulseCount(bytes: 0) == 0)
        #expect(GraphMotion.pulseCount(bytes: 500) == 1)
        #expect(GraphMotion.pulseCount(bytes: 5_000_000) == 3)
    }

    @Test func pulsesRunAlongTheEdgeAndStartAgain() {
        let first = GraphMotion.pulsePositions(count: 2, at: 0, id: "x")
        #expect(first.count == 2 && first.allSatisfy { $0 >= 0 && $0 < 1 })
        #expect(GraphMotion.pulsePositions(count: 2, at: GraphMotion.pulsePeriod, id: "x").map { ($0 * 1000).rounded() }
                == first.map { ($0 * 1000).rounded() })
    }
}
