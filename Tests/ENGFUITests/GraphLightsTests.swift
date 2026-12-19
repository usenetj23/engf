import ENGFCore
import Foundation
import Testing
@testable import ENGFUI

@MainActor @Suite("Traffic graph lights") struct GraphLightsTests {
    private static func geometry() -> GraphGeometry {
        let flows = [T.flow(T.browser, host: "a.example", ip: "203.0.113.8", cc: "DE", country: "Germany", sent: 900),
                     T.flow(T.slack, host: "b.example", ip: "203.0.113.9", cc: "IE", country: "Ireland", sent: 50)]
        let scene = GraphScene.make(.init(data: GraphData(ConnectionSums(flows))), .init(mode: .wan))
        return GraphGeometry(scene, size: CGSize(width: 1_000, height: 700))
    }

    @Test func lightsRunOnlyAlongWhatIsShownAndStayInTheView() {
        let geometry = Self.geometry()
        #expect(GraphLights.moves(geometry))
        let all = GraphLights(geometry, viewport: GraphViewport(), lit: geometry.nodes.map { _ in true }, offset: CGPoint(x: 20, y: 10), time: 1_000)
        let dots = all.outgoing[0].boundingRect.union(all.incoming[0].boundingRect)
        #expect(!all.outgoing[0].isEmpty)
        #expect(CGRect(x: 0, y: 0, width: 1_040, height: 720).contains(dots))
        let none = GraphLights(geometry, viewport: GraphViewport(), lit: geometry.nodes.map { _ in false }, offset: .zero, time: 1_000)
        let empty = (none.outgoing + none.incoming + [none.halos]).allSatisfy { $0.isEmpty }
        #expect(empty)
    }

    @Test func aFrameIsCheap() {
        let geometry = Self.geometry(), lit = geometry.nodes.map { _ in true }
        let start = ContinuousClock.now
        for frame in 0..<200 { _ = GraphLights(geometry, viewport: GraphViewport(), lit: lit, offset: .zero, time: Double(frame) / 20) }
        #expect(ContinuousClock.now - start < .milliseconds(200))
    }
}
