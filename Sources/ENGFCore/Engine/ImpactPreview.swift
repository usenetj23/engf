import Foundation

public struct ImpactPreview: Sendable, Equatable {
    public static let days = 7
    public static let limit = 5_000
    public static let examplesPerApp = 20

    public enum Change: String, Sendable, CaseIterable, Identifiable {
        case denied, allowed, asked
        public var id: String { rawValue }
    }

    public struct Example: Sendable, Hashable {
        public var target: String
        public var port: UInt16
        public var transport: TransportProtocol
        public var direction: TrafficDirection
        public var before: RuleAction
    }

    public struct AppImpact: Sendable, Equatable, Identifiable {
        public var id: String
        public var appName: String
        public var count: Int
        public var examples: [Example]
    }

    public struct Ending: Sendable, Hashable, Identifiable {
        public var id: String
        public var appName: String
        public var target: String
        public var port: UInt16
    }

    public var denied: [AppImpact] = []
    public var allowed: [AppImpact] = []
    public var asked: [AppImpact] = []
    public var ending: [Ending] = []
    public var checked = 0

    public subscript(change: Change) -> [AppImpact] {
        switch change {
        case .denied: denied
        case .allowed: allowed
        case .asked: asked
        }
    }

    public func total(_ change: Change) -> Int { self[change].reduce(0) { $0 + $1.count } }

    public var isEmpty: Bool { denied.isEmpty && allowed.isEmpty && asked.isEmpty && ending.isEmpty }

    public static func deciding(_ configuration: RuleEngine.Configuration) -> RuleEngine.Configuration {
        var c = configuration
        c.filterEnabled = true
        c.pause = nil
        c.monitorOnly = false
        return c
    }

    public static func recent(_ connections: [Connection], now: Date, days: Int = days, limit: Int = limit) -> [ConnectionRequest] {
        let since = now.addingTimeInterval(-Double(days) * 86_400)
        var seen = Set<ConnectionRequest>()
        var result: [ConnectionRequest] = []
        for c in connections.filter({ $0.lastSeen >= since }).sorted(by: { $0.lastSeen > $1.lastSeen }) {
            guard result.count < limit else { break }
            let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
            if seen.insert(request).inserted { result.append(request) }
        }
        return result
    }

    public static func compute(old: RuleEngine, new: RuleEngine, recent: [ConnectionRequest], open: [ConnectionRequest],
                               now: Date) -> ImpactPreview {
        var groups: [Change: [String: AppImpact]] = [:]
        for request in recent {
            let before = decided(old.evaluate(request, now: now))
            let after = decided(new.evaluate(request, now: now))
            guard before != after, let change = change(to: after) else { continue }
            let key = request.app.id
            var impact = groups[change]?[key] ?? AppImpact(id: key, appName: request.app.name, count: 0, examples: [])
            impact.count += 1
            if impact.examples.count < examplesPerApp {
                impact.examples.append(Example(target: target(request), port: request.servicePort, transport: request.transport,
                                               direction: request.direction, before: before))
            }
            groups[change, default: [:]][key] = impact
        }
        let sorted = { (change: Change) -> [AppImpact] in
            (groups[change] ?? [:]).values.sorted { ($0.count, $1.appName) > ($1.count, $0.appName) }
        }
        var seen = Set<String>()
        let ending = open.compactMap { request -> Ending? in
            guard OpenFlowCut.applies(to: request, new: new, old: old, now: now) else { return nil }
            let id = "\(request.app.id)|\(target(request))|\(request.servicePort)|\(request.transport.rawValue)|\(request.direction.rawValue)"
            guard seen.insert(id).inserted else { return nil }
            return Ending(id: id, appName: request.app.name, target: target(request), port: request.servicePort)
        }
        return ImpactPreview(denied: sorted(.denied), allowed: sorted(.allowed), asked: sorted(.asked), ending: ending,
                             checked: recent.count)
    }

    static func decided(_ verdict: Verdict) -> RuleAction {
        verdict.reason.hasPrefix(ConnectionExplainer.reportOnlyPrefix) ? verdict.action : verdict.wouldHave ?? verdict.action
    }

    private static func change(to action: RuleAction) -> Change? {
        switch action {
        case .deny: .denied
        case .allow: .allowed
        case .ask: .asked
        case .pass: nil
        }
    }

    private static func target(_ request: ConnectionRequest) -> String {
        if let host = request.host, !host.isEmpty { return host }
        return request.ip ?? ""
    }
}
