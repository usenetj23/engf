import ENGFCore
import Foundation
import simd

nonisolated struct GlobeCamera: Equatable, Sendable {
    var longitude: Double = 10
    var latitude: Double = 30
    var zoom: Double = 1
    var flatness: Double = 0

    static let zooms = 1.0...400.0
    private static let steepest = 82.0

    var isFlat: Bool { flatness > 0.5 }

    func radius(in size: CGSize) -> Double { min(size.width, size.height) * 0.42 * zoom }
    func flatScale(in size: CGSize) -> Double { MapViewport.fitScale(in: size) * zoom }
    func pointsPerDegree(in size: CGSize) -> Double { isFlat ? flatScale(in: size) : radius(in: size) * .pi / 180 }


    private static func onSphere(_ longitude: Double, _ latitude: Double) -> SIMD3<Double> {
        let x = longitude * .pi / 180, y = latitude * .pi / 180
        return SIMD3(cos(y) * cos(x), cos(y) * sin(x), sin(y))
    }

    private var axes: (right: SIMD3<Double>, up: SIMD3<Double>, forward: SIMD3<Double>) {
        let x = longitude * .pi / 180, y = latitude * .pi / 180
        return (SIMD3(-sin(x), cos(x), 0), SIMD3(-sin(y) * cos(x), -sin(y) * sin(x), cos(y)), SIMD3(cos(y) * cos(x), cos(y) * sin(x), sin(y)))
    }

    func point(of place: GeoPoint, in size: CGSize) -> CGPoint? {
        let p = Self.onSphere(place.longitude, place.latitude), a = axes, r = radius(in: size), s = flatScale(in: size)
        guard dot(p, a.forward) * (1 - flatness) + flatness > 0.05 else { return nil }
        let round = SIMD2(dot(p, a.right), -dot(p, a.up)) * r
        let flat = SIMD2(place.longitude - longitude, latitude - place.latitude) * s
        let d = round * (1 - flatness) + flat * flatness
        return CGPoint(x: size.width / 2 + d.x, y: size.height / 2 + d.y)
    }

    func place(at point: CGPoint, in size: CGSize) -> GeoPoint? {
        let x = point.x - size.width / 2, y = size.height / 2 - point.y
        if isFlat {
            let s = flatScale(in: size)
            guard s > 0 else { return nil }
            let found = GeoPoint(longitude: longitude + x / s, latitude: latitude + y / s)
            return abs(found.longitude) <= 180 && abs(found.latitude) <= 90 ? found : nil
        }
        let r = radius(in: size)
        guard r > 0, hypot(x, y) <= r else { return nil }
        let a = axes, dx = x / r, dy = y / r
        let p = dx * a.right + dy * a.up + max(0, 1 - dx * dx - dy * dy).squareRoot() * a.forward
        return GeoPoint(longitude: atan2(p.y, p.x) * 180 / .pi, latitude: asin(min(max(p.z, -1), 1)) * 180 / .pi)
    }


    func clamped(in size: CGSize) -> GlobeCamera {
        var c = self
        c.zoom = min(max(zoom, Self.zooms.lowerBound), Self.zooms.upperBound)
        if c.isFlat {
            let v = MapViewport(zoom: c.zoom, center: CGPoint(x: longitude + 180, y: MapProjection.topLatitude - latitude)).clamped(in: size)
            c.longitude = v.center.x - 180
            c.latitude = MapProjection.topLatitude - v.center.y
        } else {
            c.latitude = min(max(latitude, -Self.steepest), Self.steepest)
            c.longitude = longitude - 360 * ((longitude + 180) / 360).rounded(.down)
        }
        return c
    }

    func dragged(by delta: CGSize, in size: CGSize) -> GlobeCamera {
        let scale = pointsPerDegree(in: size)
        guard scale > 0 else { return self }
        var c = self
        c.longitude -= delta.width / scale / (isFlat ? 1 : max(cos(latitude * .pi / 180), 0.3))
        c.latitude += delta.height / scale
        return c.clamped(in: size)
    }

    func zoomed(by factor: Double, about anchor: CGPoint, in size: CGSize) -> GlobeCamera {
        var c = self
        c.zoom = min(max(zoom * factor, Self.zooms.lowerBound), Self.zooms.upperBound)
        if let before = place(at: anchor, in: size), let after = c.place(at: anchor, in: size) {
            c.longitude += Self.turn(from: after.longitude, to: before.longitude)
            c.latitude += before.latitude - after.latitude
        }
        return c.clamped(in: size)
    }

    func centred(on place: GeoPoint, closest: Double, in size: CGSize) -> GlobeCamera {
        var c = self
        c.longitude = place.longitude
        c.latitude = place.latitude
        c.zoom = max(zoom, closest)
        return c.clamped(in: size)
    }

    func fitting(_ places: [GeoPoint], in size: CGSize, closest: Double = 12) -> GlobeCamera? {
        guard let first = places.first, size.width > 0, size.height > 0 else { return nil }
        var c = self
        if isFlat {
            let box = places.compactMap(MapProjection.project).reduce(CGRect.null) { $0.union(CGRect(origin: $1, size: .zero)) }
            guard !box.isNull else { return nil }
            let v = MapViewport.fitting(box, in: size, maxZoom: closest)
            c.zoom = v.zoom
            c.longitude = v.center.x - 180
            c.latitude = MapProjection.topLatitude - v.center.y
            return c.clamped(in: size)
        }
        let spots = places.map { Self.onSphere($0.longitude, $0.latitude) }
        let sum = spots.reduce(SIMD3<Double>(), +)
        let middle = length(sum) > 1e-6 ? normalize(sum) : Self.onSphere(first.longitude, first.latitude)
        let widest = spots.map { acos(min(max(dot($0, middle), -1), 1)) }.max() ?? 0
        c.longitude = atan2(middle.y, middle.x) * 180 / .pi
        c.latitude = asin(min(max(middle.z, -1), 1)) * 180 / .pi
        c.zoom = 1
        let room = min(size.width, size.height) / 2 - 48
        if widest < .pi / 2.5, room > 0 { c.zoom = min(room / (c.radius(in: size) * max(sin(widest), 1e-4)), closest) }
        return c.clamped(in: size)
    }

    static func turn(from: Double, to: Double) -> Double {
        let d = (to - from).truncatingRemainder(dividingBy: 360)
        return d > 180 ? d - 360 : d < -180 ? d + 360 : d
    }

    func between(_ other: GlobeCamera, _ t: Double) -> GlobeCamera {
        var c = self
        let way = flatness < 1 && other.flatness < 1 ? Self.turn(from: longitude, to: other.longitude) : other.longitude - longitude
        c.longitude += way * t
        c.latitude += (other.latitude - latitude) * t
        c.zoom = zoom * pow(other.zoom / zoom, t)
        c.flatness += (other.flatness - flatness) * t
        return c
    }
}

@Observable
final class GlobeStage {
    private(set) var camera = GlobeCamera() {
        didSet {
            let step = Int((log2(max(camera.zoom, 1)) * 3).rounded(.down))
            if step != zoomStep { zoomStep = step }
            if camera.isFlat != isFlat { isFlat = camera.isFlat }
            cameraChanged()
        }
    }
    private(set) var zoomStep = 0
    private(set) var isFlat = false

    @ObservationIgnored var cameraChanged: () -> Void = {}
    @ObservationIgnored private var way: (from: GlobeCamera, to: GlobeCamera, start: TimeInterval?, duration: Double)?
    var isOnTheWay: Bool { way != nil }
    var target: GlobeCamera { way?.to ?? camera }
    static func zoom(ofStep step: Int) -> Double { pow(2, Double(step) / 3) }

    func set(_ new: GlobeCamera) {
        way = nil
        if new != camera { camera = new }
    }

    func go(to new: GlobeCamera, duration: Double) {
        guard new != camera, duration > 0 else { return set(new) }
        way = (camera, new, nil, duration)
        cameraChanged()
    }

    func step(at now: TimeInterval) {
        guard let way else { return }
        guard let start = way.start else { self.way?.start = now; return }
        let t = min((now - start) / way.duration, 1)
        if t >= 1 { self.way = nil }
        let eased = 1 - pow(1 - t, 3)
        camera = t >= 1 ? way.to : way.from.between(way.to, eased)
    }
}
