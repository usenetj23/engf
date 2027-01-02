import Foundation

public struct BlocklistMatches: Sendable, Equatable {
    public static let examplesPerApp = 50

    public struct Example: Sendable, Hashable, Identifiable {
        public var id: String
        public var target: String
        public var port: UInt16
        public var entry: String
        public var action: RuleAction
    }

    public struct App: Sendable, Equatable, Identifiable {
        public var id: String
        public var name: String
        public var count: Int
        public var examples: [Example]
    }

    public var apps: [App] = []
    public var checked = 0
    public var total: Int { apps.reduce(0) { $0 + $1.count } }

    public static func find(_ list: Blocklist, in connections: [Connection]) -> BlocklistMatches? {
        let index = BlocklistIndex(lists: [list])
        var found: [String: App] = [:], result = BlocklistMatches()
        for (number, c) in connections.filter({ $0.direction == .outgoing }).sorted(by: { $0.lastSeen > $1.lastSeen }).enumerated() {
            if number % 1_024 == 0, Task.isCancelled { return nil }
            result.checked += 1
            guard list.scope == .allApps || KnownBrowsers.isBrowser(c.app), let hit = index.match(host: c.endpoint.host, ip: c.endpoint.ip) else { continue }
            var app = found[c.app.id] ?? App(id: c.app.id, name: c.app.name, count: 0, examples: [])
            app.count += 1
            if app.examples.count < examplesPerApp {
                app.examples.append(Example(id: c.id, target: c.endpoint.displayHost, port: c.servicePort, entry: hit.entry, action: c.verdict.action))
            }
            found[c.app.id] = app
        }
        result.apps = found.values.sorted { ($0.count, $1.name) > ($1.count, $0.name) }
        return result
    }
}
