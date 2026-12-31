import Foundation

public enum HomeLocationSource: String, Sendable, Codable, CaseIterable, Hashable {
    case region
    case locationServices
    case pinned
}

public enum HomeLocation {
    static let fixPrecision = 100.0

    public static func resolve(source: HomeLocationSource, region: GeoLocation?, pinned: GeoPoint?, fix: GeoPoint?) -> GeoLocation? {
        let chosen: GeoLocation? = switch source {
        case .region: nil
        case .locationServices: fix.flatMap { place($0, called: tr("This Mac")) }
        case .pinned: pinned.flatMap { place($0, called: tr("Pinned location")) }
        }
        return chosen ?? region
    }

    public static func coarse(latitude: Double, longitude: Double) -> GeoPoint {
        let round = { (degrees: Double) in (degrees * fixPrecision).rounded() / fixPrecision }
        return GeoPoint(longitude: round(longitude), latitude: round(latitude))
    }

    public static func isValid(_ point: GeoPoint) -> Bool {
        guard point.latitude.isFinite, point.longitude.isFinite, point.latitude != 0 || point.longitude != 0 else { return false }
        return (-90...90).contains(point.latitude) && (-180...180).contains(point.longitude)
    }

    private static func place(_ point: GeoPoint, called name: String) -> GeoLocation? {
        isValid(point) ? GeoLocation(city: name, country: "", countryCode: "", latitude: point.latitude, longitude: point.longitude) : nil
    }
}
