import ENGFRust
import Foundation

public final class GlobeMesh: Sendable {
    public let codes: [String]
    private nonisolated(unsafe) let mesh: OpaquePointer

    public init(_ map: WorldMap) {
        let countries = map.countries.map { ($0, Self.extent($0)) }.sorted { $0.1 != $1.1 ? $0.1 > $1.1 : $0.0.code < $1.0.code }.map(\.0)
        codes = countries.map(\.code)
        var points: [(Double, Double)] = []
        var rings: [(UInt32, UInt32)] = []
        for (number, country) in countries.enumerated() {
            for ring in country.rings {
                points += ring.map { ($0.longitude, $0.latitude) }
                rings.append((UInt32(clamping: ring.count), UInt32(clamping: number)))
            }
        }
        mesh = engf_globe_new(points, points.count, rings, rings.count)
    }

    deinit { engf_globe_free(mesh) }

    private static func extent(_ country: CountryShape) -> Double {
        country.rings.map { ring in
            let x = ring.map(\.longitude), y = ring.map(\.latitude)
            return ((x.max() ?? 0) - (x.min() ?? 0)) * ((y.max() ?? 0) - (y.min() ?? 0))
        }.max() ?? 0
    }

    public func countryCode(at point: GeoPoint) -> String? {
        let number = engf_globe_country(mesh, point.longitude, point.latitude)
        return codes.indices.contains(Int(number)) ? codes[Int(number)] : nil
    }

    public static func markers(_ places: [GeoPoint], reach: Double, isFlat: Bool) -> [Int] {
        let points = places.map { ($0.longitude, $0.latitude) }
        var leaders = [UInt32](repeating: 0, count: places.count)
        engf_globe_markers(points, points.count, reach, isFlat, &leaders)
        return leaders.map(Int.init)
    }

    public struct FlatView: Equatable, Sendable {
        public var center: GeoPoint
        public var zoom: Double

        public init(center: GeoPoint, zoom: Double) { self.center = center; self.zoom = zoom }

        fileprivate init(_ raw: EngfFlatView) { self.init(center: GeoPoint(longitude: raw.longitude, latitude: raw.latitude), zoom: raw.zoom) }
        fileprivate var raw: EngfFlatView { EngfFlatView(longitude: center.longitude, latitude: center.latitude, zoom: zoom) }
    }

    public static func flatScale(width: Double, height: Double) -> Double { engf_globe_flat_scale(width, height) }

    public static func clamped(_ view: FlatView, width: Double, height: Double) -> FlatView {
        FlatView(engf_globe_flat_clamp(view.raw, width, height))
    }

    public static func fitting(_ places: [GeoPoint], width: Double, height: Double, closest: Double) -> FlatView? {
        let points = places.map { ($0.longitude, $0.latitude) }
        var found = EngfFlatView(longitude: 0, latitude: 0, zoom: 1)
        return engf_globe_flat_fit(points, points.count, width, height, closest, &found) ? FlatView(found) : nil
    }

    public func withCorners<R>(_ body: (UnsafeRawBufferPointer, _ count: Int) throws -> R) rethrows -> R {
        var count = 0
        let first = engf_globe_corners(mesh, &count)
        return try withExtendedLifetime(self) { try body(UnsafeRawBufferPointer(UnsafeBufferPointer(start: first, count: count)), count) }
    }

    public func withSides<R>(_ body: (UnsafeRawBufferPointer, _ count: Int) throws -> R) rethrows -> R {
        var count = 0
        let first = engf_globe_sides(mesh, &count)
        return try withExtendedLifetime(self) { try body(UnsafeRawBufferPointer(UnsafeBufferPointer(start: first, count: count)), count) }
    }
}
