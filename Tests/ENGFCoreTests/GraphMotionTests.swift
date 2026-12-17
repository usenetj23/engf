import Foundation
import CoreGraphics
import Testing
@testable import ENGFCore

struct GraphMotionTests {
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
