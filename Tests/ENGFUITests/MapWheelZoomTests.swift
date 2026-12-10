import CoreGraphics
import MapKit
import Testing
@testable import ENGFUI

@MainActor
@Suite("Map wheel zoom")
struct MapWheelZoomTests {
    private let region = MKCoordinateRegion(center: .init(latitude: 50, longitude: 10),
                                            span: .init(latitudeDelta: 40, longitudeDelta: 80))
    private let size = CGSize(width: 800, height: 600)

    @Test("the place under the pointer stays under it")
    func keepsThePoint() {
        let point = CGPoint(x: 600, y: 150)
        let before = AppleMapView.coordinate(at: point, size: size, region: region)

        let zoomed = AppleMapView.zoomed(region, factor: 0.5, at: point, size: size)
        let after = AppleMapView.coordinate(at: point, size: size, region: zoomed)

        #expect(zoomed.span.longitudeDelta == 40)
        #expect(abs(after.longitude - before.longitude) < 0.001)
        #expect(abs(after.latitude - before.latitude) < 0.001)
    }

    @Test("the middle of the view is the middle of the region")
    func middle() {
        let middle = AppleMapView.coordinate(at: CGPoint(x: 400, y: 300), size: size, region: region)

        #expect(abs(middle.longitude - 10) < 0.001)
        #expect(abs(middle.latitude - 50) < 0.001)
    }

    @Test("zoom stops at the whole world and at street level")
    func limits() {
        let out = AppleMapView.zoomed(region, factor: 100, at: .zero, size: size)
        let near = AppleMapView.zoomed(region, factor: 0.0000001, at: .zero, size: size)

        #expect(out.span.longitudeDelta == 360)
        #expect(out.center.latitude <= 80 && out.center.latitude >= -80)
        #expect(near.span.longitudeDelta == 0.0005)
    }
}
