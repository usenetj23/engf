import SwiftUI
import ENGFCore

struct MapFilter: Equatable {
    var range: TrafficRange = .h24
    var search = ""
}

struct MapSelection: Equatable {
    var countryCode: String?
    var cityID: String?

    func includes(_ c: Connection) -> Bool {
        guard let countryCode, let g = c.endpoint.geo, g.countryCode == countryCode else { return false }
        return cityID == nil || g.id == cityID
    }
}

struct MapAggregate: Equatable {
    var pins: [MapPin]
    var pinBytes: [String: UInt64]
    var pinApps: [String: Int]
    var countries: [CountryStat]
    var countryApps: [String: Int]
    var active: Set<String> = []

    static let empty = MapAggregate(pins: [], pinBytes: [:], pinApps: [:], countries: [], countryApps: [:])

    static func make(from sums: ConnectionSums, activeSince: Date = .distantFuture) -> MapAggregate {
        var result = empty
        for sum in sums.by(.place) {
            guard let g = sum.sample.endpoint.geo else { continue }
            result.pins.append(MapPin(id: g.id, city: g.city, region: g.region, country: g.country, countryCode: g.countryCode,
                                      latitude: g.latitude, longitude: g.longitude, connections: sum.connections, denied: sum.denied))
            result.pinBytes[g.id] = sum.bytes
            result.pinApps[g.id] = sum.applications
            if sum.lastActive >= activeSince { result.active.insert(g.id) }
        }
        for sum in sums.by(.country) {
            guard let stat = CountryStat(sum) else { continue }
            result.countries.append(stat)
            result.countryApps[stat.countryCode] = sum.applications
        }
        result.pins.sort { ($1.connections, $0.id) < ($0.connections, $1.id) }
        result.countries.sort(by: CountryStat.isBusier)
        return result
    }

    var maxCountryConnections: Int { countries.map(\.connections).max() ?? 0 }
    func stat(for code: String?) -> CountryStat? {
        guard let code else { return nil }
        return countries.first { $0.countryCode == code }
    }

    func pin(id: String?) -> MapPin? {
        guard let id else { return nil }
        return pins.first { $0.id == id }
    }

    func cities(in code: String?) -> [MapPin] {
        guard let code else { return [] }
        return pins.filter { $0.countryCode == code && $0.hasCity }
    }
}

extension CountryStat {
    init?(_ sum: ConnectionSums.Sum) {
        guard let place = sum.sample.endpoint.geo else { return nil }
        self.init(countryCode: place.countryCode, country: place.country, connections: sum.connections, denied: sum.denied, bytes: sum.bytes)
    }

    static func isBusier(_ a: CountryStat, _ b: CountryStat) -> Bool { (b.connections, a.countryCode) < (a.connections, b.countryCode) }
}
