import Foundation

public struct ImpactPreview: Sendable, Equatable {
    public static let days = 7
    public static let limit = 5_000
    public static let examplesPerApp = 20

    public enum Change: String, Sendable, CaseIterable, Identifiable {
        case denied, allowed, asked
        public var id: String { rawValue }
    }

    public struct Past: Sendable, Hashable {
        public var request: ConnectionRequest
        public var at: Date
        public init(_ request: ConnectionRequest, at: Date) { self.request = request; self.at = at }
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

    public static func deciding(_ configuration: RuleEngine.Configuration, now: Date = Date()) -> RuleEngine.Configuration {
        var c = configuration
        c.rules.removeAll { if case .until(let end) = $0.lifetime { end <= now } else { false } }
        c.filterEnabled = true
        c.pause = nil
        c.monitorOnly = false
        return c
    }

    public static func recent(_ connections: [Connection], now: Date, days: Int = days, limit: Int = limit) -> [Past] {
        let since = now.addingTimeInterval(-Double(days) * 86_400)
        var seen = Set<ConnectionRequest>()
        var result: [Past] = []
        for c in connections.filter({ $0.lastSeen >= since }).sorted(by: { $0.lastSeen > $1.lastSeen }) {
            guard result.count < limit else { break }
            let request = ConnectionRequest(c)
            if seen.insert(request).inserted { result.append(Past(request, at: c.lastSeen)) }
        }
        return result
    }

    public static func compute(old: RuleEngine, new: RuleEngine, recent: [Past], open: [ConnectionRequest],
                               now: Date) -> ImpactPreview {
        var groups: [Change: [String: AppImpact]] = [:]
        for past in recent {
            let request = past.request
            let before = decided(old.evaluate(request, now: past.at))
            let after = decided(new.evaluate(request, now: past.at))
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
        verdict.reason.hasPrefix(VerdictReason.reportOnlyPrefix) ? verdict.action : verdict.wouldHave ?? verdict.action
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
