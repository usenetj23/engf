import ENGFCore
import Foundation

struct MapFilter: Equatable {
    var range: TrafficRange = .h24
    var search = ""
}

struct MapSelection: Equatable {
    var countryCode: String?
    var cityID: String?

    func includes(_ connection: Connection) -> Bool {
        guard let place = connection.endpoint.geo, let countryCode, place.countryCode == countryCode else { return false }
        return cityID.map { $0 == place.id } ?? true
    }
}

struct MapAggregate: Equatable {
    var pins: [MapPin] = []
    var pinBytes: [String: UInt64] = [:]
    var pinApps: [String: Int] = [:]
    var countries: [CountryStat] = []
    var countryApps: [String: Int] = [:]
    var active: Set<String> = []

    static let empty = MapAggregate()

    static func make(from sums: ConnectionSums, activeSince: Date = .distantFuture) -> MapAggregate {
        let places = sums.by(.place).compactMap { sum in sum.sample.endpoint.geo.map { (sum: sum, at: $0) } }
        let countries = sums.by(.country).compactMap { sum in CountryStat(sum).map { (sum: sum, stat: $0) } }
        func latest<Value>(_ pairs: [(String, Value)]) -> [String: Value] { Dictionary(pairs) { _, later in later } }
        return MapAggregate(
            pins: places.map { MapPin(id: $0.at.id, city: $0.at.city, region: $0.at.region, country: $0.at.country, countryCode: $0.at.countryCode,
                                      latitude: $0.at.latitude, longitude: $0.at.longitude, connections: $0.sum.connections, denied: $0.sum.denied) }
                .sorted { ($1.connections, $0.id) < ($0.connections, $1.id) },
            pinBytes: latest(places.map { ($0.at.id, $0.sum.bytes) }),
            pinApps: latest(places.map { ($0.at.id, $0.sum.applications) }),
            countries: countries.map(\.stat).sorted(by: CountryStat.isBusier),
            countryApps: latest(countries.map { ($0.stat.countryCode, $0.sum.applications) }),
            active: Set(places.filter { $0.sum.lastActive >= activeSince }.map(\.at.id)))
    }

    var maxCountryConnections: Int { countries.lazy.map(\.connections).max() ?? 0 }

    func stat(for code: String?) -> CountryStat? { code.flatMap { code in countries.first { $0.countryCode == code } } }

    func pin(id: String?) -> MapPin? { id.flatMap { id in pins.first { $0.id == id } } }

    func cities(in code: String?) -> [MapPin] { code.map { code in pins.filter { $0.hasCity && $0.countryCode == code } } ?? [] }
}

extension CountryStat {
    var countryTitle: String { GeoLocation(country: country, countryCode: countryCode, latitude: 0, longitude: 0).countryTitle }

    init?(_ sum: ConnectionSums.Sum) {
        guard let place = sum.sample.endpoint.geo else { return nil }
        self.init(countryCode: place.countryCode, country: place.country, connections: sum.connections, denied: sum.denied, bytes: sum.bytes)
    }

    static func isBusier(_ a: CountryStat, _ b: CountryStat) -> Bool { (b.connections, a.countryCode) < (a.connections, b.countryCode) }
}
