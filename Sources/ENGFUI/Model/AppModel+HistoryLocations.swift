import Foundation
import ENGFCore

extension AppModel {
    func refreshLocations() {
        guard let geoIP else { return }
        if let geoLibrary, geoLibrary.info == nil { return }
        locationRefresh?.cancel()
        let addresses = Dictionary(flows.values.map { ($0.id, $0.endpoint.ip) }, uniquingKeysWith: { first, _ in first })
        locationRefresh = Task { [weak self] in
            let found = await Task.detached(priority: .utility) { Self.locate(addresses, in: geoIP) }.value
            guard !Task.isCancelled else { return }
            self?.applyLocations(found)
        }
    }

    nonisolated private static func locate(_ addresses: [String: String], in geoIP: any GeoIPResolving) -> [String: GeoLocation?] {
        var places: [String: GeoLocation?] = [:]
        for ip in Set(addresses.values) { places[ip] = .some(geoIP.lookup(ip: ip)) }
        return addresses.mapValues { places[$0] ?? nil }
    }

    func applyLocations(_ found: [String: GeoLocation?]) {
        let moved = found.filter { id, geo in flows[id].map { $0.endpoint.geo != geo } ?? false }
        guard !moved.isEmpty else { return }
        for (id, geo) in moved {
            flows[id]?.endpoint.geo = geo
            dirtyFlowIDs.insert(id)
        }
        rebuildConnections()
    }

    public func loadDetailedWorldMap() {
        guard detailedWorldMap == nil, !detailedWorldMapLoading, let url = detailedWorldMapURL else { return }
        detailedWorldMapLoading = true
        Task { [weak self] in
            let map = await Task.detached(priority: .utility) { try? WorldMap(url: url) }.value
            guard let self else { return }
            guard let map, !map.isEmpty else {
                self.log.error("Detailed map outlines could not be loaded from \(url.lastPathComponent, privacy: .public)")
                return
            }
            self.detailedWorldMap = map
        }
    }
}
