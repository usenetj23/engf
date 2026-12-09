import Foundation

public protocol GeoIPResolving: Sendable {
    func lookup(ip: String) -> GeoLocation?
}
