import Foundation

public enum HomeLocationSource: String, Sendable, Codable, CaseIterable, Hashable {
    case region
    case locationServices
    case pinned
}

public enum HomeLocation {
    static let fixPrecision = 100.0

    public static func resolve(source: HomeLocationSource, region: GeoLocation?, pinned: GeoPoint?, fix: GeoPoint?) -> GeoLocation? {
        switch source {
        case .region:
            return region
        case .locationServices:
            return fix.flatMap { located($0, name: "This Mac") } ?? region
        case .pinned:
            return pinned.flatMap { located($0, name: "Pinned location") } ?? region
        }
    }

    public static func coarse(latitude: Double, longitude: Double) -> GeoPoint {
        GeoPoint(longitude: (longitude * fixPrecision).rounded() / fixPrecision,
                 latitude: (latitude * fixPrecision).rounded() / fixPrecision)
    }

    public static func isValid(_ p: GeoPoint) -> Bool {
        p.latitude.isFinite && p.longitude.isFinite && abs(p.latitude) <= 90 && abs(p.longitude) <= 180
            && !(p.latitude == 0 && p.longitude == 0)
    }

    private static func located(_ p: GeoPoint, name: String) -> GeoLocation? {
        guard isValid(p) else { return nil }
        return GeoLocation(city: name, country: "", countryCode: "", latitude: p.latitude, longitude: p.longitude)
    }
}
