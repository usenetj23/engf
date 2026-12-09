import SwiftUI
import ENGFCore

enum MapShow: String, CaseIterable, Identifiable {
    case all, allowed, denied
    var id: String { rawValue }
    var title: String {
        switch self { case .all: "All"; case .allowed: "Allowed"; case .denied: "Denied" }
    }

    func includes(_ c: Connection) -> Bool {
        switch self { case .all: true; case .allowed: !c.isDenied; case .denied: c.isDenied }
    }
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

    static let empty = MapAggregate(pins: [], pinBytes: [:], pinApps: [:], countries: [], countryApps: [:])

    static func make(from connections: [Connection], show: MapShow = .all, appID: String? = nil) -> MapAggregate {
        var pins: [String: MapPin] = [:]
        var pinBytes: [String: UInt64] = [:]
        var pinApps: [String: Set<String>] = [:]
        var countries: [String: CountryStat] = [:]
        var countryApps: [String: Set<String>] = [:]
        for c in connections where (appID == nil || c.app.id == appID) && show.includes(c) {
            guard let g = c.endpoint.geo, !g.isLocal else { continue }
            let bytes = c.bytesSent + c.bytesReceived
            var p = pins[g.id] ?? MapPin(id: g.id, city: g.city, region: g.region, country: g.country, countryCode: g.countryCode,
                                         latitude: g.latitude, longitude: g.longitude, connections: 0, denied: 0)
            p.connections += c.connectionCount
            if c.isDenied { p.denied += c.connectionCount }
            pins[g.id] = p
            pinBytes[g.id, default: 0] += bytes
            pinApps[g.id, default: []].insert(c.app.id)
            var s = countries[g.countryCode] ?? CountryStat(countryCode: g.countryCode, country: g.country, connections: 0, denied: 0, bytes: 0)
            s.connections += c.connectionCount
            if c.isDenied { s.denied += c.connectionCount }
            s.bytes += bytes
            countries[g.countryCode] = s
            countryApps[g.countryCode, default: []].insert(c.app.id)
        }
        return MapAggregate(
            pins: pins.values.sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.id < $1.id },
            pinBytes: pinBytes,
            pinApps: pinApps.mapValues(\.count),
            countries: countries.values.sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.countryCode < $1.countryCode },
            countryApps: countryApps.mapValues(\.count))
    }

    var maxCountryConnections: Int { countries.map(\.connections).max() ?? 0 }
    var maxPinConnections: Int { pins.map(\.connections).max() ?? 0 }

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

    var isCountryLevel: Bool { !pins.isEmpty && pins.allSatisfy { !$0.hasCity } }

    func marks() -> [MapPinMark] {
        pins.compactMap { pin in
            MapProjection.project(latitude: pin.latitude, longitude: pin.longitude).map {
                MapPinMark(id: pin.id, countryCode: pin.countryCode, base: $0, connections: pin.connections,
                           isDenied: pin.allDenied, denied: pin.denied, name: pin.city)
            }
        }
    }
}
