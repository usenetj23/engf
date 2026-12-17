import Foundation

public struct BrowserSites: Sendable, Hashable, Identifiable {
    public struct Site: Sendable, Hashable, Identifiable {
        public var domain: String
        public var connections: Int
        public var bytes: UInt64
        public var id: String { domain }
    }

    public var app: AppIdentity
    public var sites: [Site]
    public var unnamedConnections: Int
    public var id: String { app.id }

    public var connections: Int { sites.reduce(unnamedConnections) { $0 + $1.connections } }

    public static func summarize(_ sums: ConnectionSums) -> [BrowserSites] {
        let browsers = Set(sums.by(.app).lazy.map(\.sample.app).filter(KnownBrowsers.isBrowser).map(\.id))
        guard !browsers.isEmpty else { return [] }
        var apps: [String: AppIdentity] = [:]
        var sites: [String: [String: Site]] = [:]
        var unnamed: [String: Int] = [:]
        for sum in sums.by(.app, .peer) where browsers.contains(sum.sample.app.id) {
            let c = sum.sample
            apps[c.app.id] = c.app
            guard let host = c.endpoint.host, IPAddress(host) == nil else {
                unnamed[c.app.id, default: 0] += sum.connections
                continue
            }
            let domain = DomainName.baseDomain(of: host)
            var site = sites[c.app.id]?[domain] ?? Site(domain: domain, connections: 0, bytes: 0)
            site.connections += sum.connections
            site.bytes &+= sum.bytes
            sites[c.app.id, default: [:]][domain] = site
        }
        return apps.values.map { app in
            BrowserSites(app: app,
                         sites: (sites[app.id] ?? [:]).values.sorted { ($1.connections, $0.domain) < ($0.connections, $1.domain) },
                         unnamedConnections: unnamed[app.id] ?? 0)
        }
        .sorted { ($1.connections, $0.app.name) < ($0.connections, $1.app.name) }
    }
}
