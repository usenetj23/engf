import Foundation
import ENGFCore

extension AppModel {
    func filterEverything(byApp app: AppIdentity) {
        viewScope.app = ViewScope.App(id: app.id, name: app.name)
    }

    func filterEverything(byApp id: String, name: String) {
        viewScope.app = ViewScope.App(id: id, name: name)
    }

    func filterEverything(byCountry code: String, name: String? = nil) {
        guard !code.isEmpty, code != "??" else { return }
        viewScope.country = ViewScope.Country(code: code, name: name ?? countryName(code))
    }

    func clearViewScope() { viewScope = ViewScope() }

    func countryName(_ code: String) -> String {
        if let seen = connections.lazy.compactMap(\.endpoint.geo).first(where: { $0.countryCode == code }) { return seen.country }
        return worldMap.country(code: code)?.name ?? code
    }

    func scopeApplications() -> [AppIdentity] { trafficApplications(range: .m12) }

    func scopeCountries() -> [ViewScope.Country] {
        var seen: [String: String] = [:]
        for c in connections {
            guard let geo = c.endpoint.geo, !geo.isLocal, geo.countryCode != "??", seen[geo.countryCode] == nil else { continue }
            seen[geo.countryCode] = geo.country
        }
        return seen.map { ViewScope.Country(code: $0.key, name: $0.value) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}

extension AppModel {
    nonisolated static func applicationTraffic(from connections: [Connection]) -> [AppTraffic] {
        var byApp: [String: AppTraffic] = [:]
        for c in connections {
            var row = byApp[c.app.id] ?? AppTraffic(app: c.app, bytesIn: 0, bytesOut: 0)
            row.bytesIn += c.bytesReceived
            row.bytesOut += c.bytesSent
            byApp[c.app.id] = row
        }
        return byApp.values.sorted { $0.total != $1.total ? $0.total > $1.total : $0.app.id < $1.app.id }
    }

    nonisolated static func trafficReport(from connections: [Connection], range: TrafficRange, appID: String?, showLocations: Bool) -> TrafficReport {
        var totals = TrafficTotals()
        var dests: [String: DestinationStat] = [:]
        var countries: [String: CountryStat] = [:]
        for c in connections {
            totals.bytesIn += c.bytesReceived
            totals.bytesOut += c.bytesSent
            totals.connections += c.connectionCount
            if c.isDenied { totals.denied += c.connectionCount }
            let host = c.endpoint.displayHost
            var d = dests[host] ?? DestinationStat(host: host, countryCode: showLocations ? (c.endpoint.geo?.countryCode ?? "??") : "??", connections: 0, denied: false)
            d.connections += c.connectionCount
            d.denied = d.denied || c.isDenied
            dests[host] = d
            guard showLocations, let g = c.endpoint.geo, !g.isLocal else { continue }
            var s = countries[g.countryCode] ?? CountryStat(countryCode: g.countryCode, country: g.country, connections: 0, denied: 0, bytes: 0)
            s.connections += c.connectionCount
            if c.isDenied { s.denied += c.connectionCount }
            s.bytes += c.bytesSent + c.bytesReceived
            countries[g.countryCode] = s
        }
        return TrafficReport(range: range, appID: appID, samples: [], totals: totals,
                             topApps: Array(applicationTraffic(from: connections).prefix(5)),
                             topDestinations: dests.values.sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.host < $1.host }.prefix(7).map { $0 },
                             countries: countries.values.sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.countryCode < $1.countryCode })
    }
}
