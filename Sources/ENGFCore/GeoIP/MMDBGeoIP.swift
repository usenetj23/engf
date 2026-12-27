import Foundation
import Synchronization

public final class MMDBGeoIP: GeoIPResolving, Sendable {
    public let reader: MMDBReader
    public let isCityLevel: Bool
    private let worldMap: WorldMap
    private let answers = Mutex<[String: GeoLocation?]>([:])
    private static let rememberedAddresses = 20_000

    public init(databaseURL: URL, worldMap: WorldMap) throws {
        reader = try MMDBReader(url: databaseURL)
        isCityLevel = reader.metadata.databaseType.localizedCaseInsensitiveContains("city")
        self.worldMap = worldMap
    }

    public func lookup(ip: String) -> GeoLocation? {
        if let known = answers.withLock({ $0[ip] }) { return known }
        let location = IPAddress(ip).flatMap { place(of: $0, written: ip) }
        answers.withLock { remembered in
            if remembered.count >= Self.rememberedAddresses { remembered.removeAll(keepingCapacity: true) }
            remembered[ip] = location
        }
        return location
    }

    private func place(of address: IPAddress, written text: String) -> GeoLocation? {
        if address.bytes.allSatisfy({ $0 == 0 }) { return nil }
        if Self.isNonRoutable(address) { return .local }
        guard let found = reader.place(of: address, written: text), let code = found.knownCountryCode else { return nil }
        let shape = worldMap.country(code: code)
        let point = found.coordinates ?? shape?.labelPoint ?? GeoPoint(longitude: 0, latitude: 0)
        return GeoLocation(city: found.city ?? "",
                           country: found.countryName ?? shape?.name ?? Locale(identifier: "en_US").localizedString(forRegionCode: code) ?? code,
                           countryCode: code, latitude: point.latitude, longitude: point.longitude,
                           region: found.coordinates == nil ? nil : found.region)
    }

    static func isNonRoutable(_ address: IPAddress) -> Bool {
        let b = address.bytes
        switch b.count {
        case 4:
            return [0, 10, 127].contains(b[0]) || b[0] >= 224 && b[0] < 240 || b == [255, 255, 255, 255]
                || b[0] == 100 && b[1] & 0xC0 == 64 || b[0] == 169 && b[1] == 254
                || b[0] == 172 && b[1] & 0xF0 == 16 || b[0] == 192 && b[1] == 168
        case 16:
            return b.dropLast().allSatisfy { $0 == 0 } && b[15] < 2 || b[0] & 0xFE == 0xFC
                || b[0] == 0xFE && b[1] & 0xC0 == 0x80 || b[0] == 0xFF
        default:
            return false
        }
    }
}
