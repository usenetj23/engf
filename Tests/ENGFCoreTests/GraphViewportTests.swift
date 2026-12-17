import Testing
import CoreGraphics
@testable import ENGFCore

@Suite("Traffic graph viewport")
struct GraphViewportTests {
    private let center = CGPoint(x: 400, y: 300)

    @Test("Screen and layout coordinates round-trip at any zoom and pan")
    func roundTrip() {
        let viewport = GraphViewport(zoom: 2.5, pan: CGSize(width: -40, height: 25))
        let layoutPoint = CGPoint(x: 123, y: 456)
        let back = viewport.layoutPoint(for: viewport.screenPoint(for: layoutPoint, center: center), center: center)
        #expect(abs(back.x - layoutPoint.x) < 0.0001)
        #expect(abs(back.y - layoutPoint.y) < 0.0001)
    }

    @Test("Zooming keeps the point under the cursor in place")
    func zoomAboutAnchor() {
        let start = GraphViewport(zoom: 1.3, pan: CGSize(width: 15, height: -10))
        let cursor = CGPoint(x: 610, y: 140)
        let underCursor = start.layoutPoint(for: cursor, center: center)
        let zoomed = start.zoomed(by: 1.8, about: cursor, center: center)
        let after = zoomed.screenPoint(for: underCursor, center: center)
        #expect(abs(after.x - cursor.x) < 0.0001)
        #expect(abs(after.y - cursor.y) < 0.0001)
        #expect(abs(zoomed.zoom - 1.3 * 1.8) < 0.0001)
    }

    @Test("Zoom is clamped and a clamped step does not drift the pan")
    func clamped() {
        let maxed = GraphViewport(zoom: GraphViewport.zoomRange.upperBound)
        let again = maxed.zoomed(by: 3, about: CGPoint(x: 10, y: 10), center: center)
        #expect(again == maxed)
        let tiny = GraphViewport().zoomed(by: 0.0001, about: center, center: center)
        #expect(tiny.zoom == GraphViewport.zoomRange.lowerBound)
    }

    @Test("Panning returns a new viewport and leaves the original unchanged")
    func panning() {
        let original = GraphViewport()
        let moved = original.panned(by: CGSize(width: 12, height: -7))
        #expect(original == GraphViewport())
        #expect(moved.pan == CGSize(width: 12, height: -7))
        #expect(moved.screenPoint(for: center, center: center) == CGPoint(x: 412, y: 293))
    }
}
