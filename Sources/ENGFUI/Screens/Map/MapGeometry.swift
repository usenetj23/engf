import SwiftUI
import ENGFCore

nonisolated enum MapProjection {
    static let width: CGFloat = 360
    static let height: CGFloat = 142
    static let topLatitude: Double = 84

    static func isValid(latitude: Double, longitude: Double) -> Bool {
        latitude.isFinite && longitude.isFinite && abs(latitude) <= 90 && abs(longitude) <= 180 && !(latitude == 0 && longitude == 0)
    }

    static func project(latitude: Double, longitude: Double) -> CGPoint? {
        guard isValid(latitude: latitude, longitude: longitude) else { return nil }
        return CGPoint(x: longitude + 180, y: topLatitude - latitude)
    }

    static func project(_ p: GeoPoint) -> CGPoint? { project(latitude: p.latitude, longitude: p.longitude) }

    static let center = CGPoint(x: width / 2, y: height / 2)
}

nonisolated struct MapViewport: Equatable, Sendable {
    static let minZoom: CGFloat = 1
    static let maxZoom: CGFloat = 400

    var zoom: CGFloat = 1
    var center: CGPoint = MapProjection.center

    static func fitScale(in size: CGSize) -> CGFloat {
        guard size.width > 0, size.height > 0 else { return 1 }
        return min(size.width / MapProjection.width, size.height / MapProjection.height)
    }

    func scale(in size: CGSize) -> CGFloat { Self.fitScale(in: size) * zoom }

    func clamped(in size: CGSize) -> MapViewport {
        var v = self
        v.zoom = min(max(zoom, Self.minZoom), Self.maxZoom)
        let s = v.scale(in: size)
        guard s > 0 else { return v }
        func clampAxis(_ c: CGFloat, view: CGFloat, extent: CGFloat) -> CGFloat {
            let half = view / s / 2
            return half * 2 >= extent ? extent / 2 : min(max(c, half), extent - half)
        }
        v.center.x = clampAxis(v.center.x, view: size.width, extent: MapProjection.width)
        v.center.y = clampAxis(v.center.y, view: size.height, extent: MapProjection.height)
        return v
    }

    static func fitting(_ rect: CGRect, in size: CGSize, margin: CGFloat = 48, maxZoom: CGFloat = 12) -> MapViewport {
        guard !rect.isNull, size.width > 2 * margin, size.height > 2 * margin else { return MapViewport() }
        let fit = fitScale(in: size)
        guard fit > 0 else { return MapViewport() }
        let w = max(rect.width, 1e-6), h = max(rect.height, 1e-6)
        let scale = min((size.width - 2 * margin) / w, (size.height - 2 * margin) / h)
        var v = MapViewport()
        v.zoom = min(max(scale / fit, minZoom), min(maxZoom, Self.maxZoom))
        v.center = CGPoint(x: rect.midX, y: rect.midY)
        return v.clamped(in: size)
    }
}

nonisolated enum MapHit: Equatable {
    case pin(id: String, countryCode: String)
    case country(code: String)

    var countryCode: String {
        switch self { case .pin(_, let c): c; case .country(let c): c }
    }
}
