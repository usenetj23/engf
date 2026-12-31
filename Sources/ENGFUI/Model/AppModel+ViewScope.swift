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
        if let seen = connections.lazy.compactMap(\.endpoint.geo).first(where: { $0.countryCode == code }) { return seen.countryTitle }
        return GeoLocation(country: worldMap.country(code: code)?.name ?? code, countryCode: code, latitude: 0, longitude: 0).countryTitle
    }

    func scopeApplications() -> [AppIdentity] { trafficApplications(range: .m12) }

    func scopeCountries() -> [ViewScope.Country] {
        var seen: [String: String] = [:]
        for c in connections {
            guard let geo = c.endpoint.geo, !geo.isLocal, geo.countryCode != "??", seen[geo.countryCode] == nil else { continue }
            seen[geo.countryCode] = geo.countryTitle
        }
        return seen.map { ViewScope.Country(code: $0.key, name: $0.value) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}
