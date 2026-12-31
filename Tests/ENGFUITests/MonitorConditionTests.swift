import ENGFCore
import Testing
@testable import ENGFUI

@MainActor private func acceptsAsBefore(_ condition: MonitorCondition, _ c: Connection) -> Bool {
    let wanted = condition.values
    guard !wanted.isEmpty else { return true }
    let hit = wanted.contains { value in
        let v = value.lowercased()
        if condition.field == .port, condition.op == .equals || condition.op == .notEquals {
            return MonitorCondition.ports(v).contains { $0.contains(c.servicePort) }
        }
        let candidates = MonitorCondition.candidates(condition.field, c)
        switch condition.op {
        case .equals, .notEquals: return candidates.contains(v)
        case .contains, .notContains: return candidates.contains { $0.contains(v) }
        case .startsWith: return candidates.contains { $0.hasPrefix(v) }
        case .endsWith: return candidates.contains { $0.hasSuffix(v) }
        }
    }
    return condition.op.isNegative ? !hit : hit
}

@Suite("Conditions of the monitor") @MainActor struct MonitorConditionTests {
    private static let texts = ["", " , ;", "safari", "SAFARI, Zen", "com.apple", "é", "github.com;", "api.github.com", "hub, .com", "192.0.2.", "::1", "443",
                                "https", "https, 8000-8100", "9-1", "70000", "PL", "poland, ??", "unknown", "tcp", "udp, icmp", "incoming, out", "in"]

    private static func connections() -> [Connection] {
        let apps = [("Safari", "com.apple.Safari"), ("Zen", nil), ("Édith", "app.e\u{301}dith")] as [(String, String?)]
        let hosts: [String?] = ["api.github.com", "GitHub.com", nil]
        let places: [GeoLocation?] = [GeoLocation(country: "Poland", countryCode: "PL", latitude: 52, longitude: 21), nil]
        let verdict = Verdict(action: .allow, source: .modeDefault(.alert), reason: "test")
        return apps.flatMap { app in
            hosts.flatMap { host in
                places.flatMap { geo in
                    [(UInt16(443), TransportProtocol.tcp), (8_050, .udp)].flatMap { port, transport in
                        [TrafficDirection.incoming, .outgoing].map { direction in
                            Connection(app: AppIdentity(name: app.0, bundleID: app.1, path: "/Applications/\(app.0).app", signing: .apple),
                                       endpoint: Endpoint(host: host, ip: host == nil ? "::1" : "192.0.2.7", port: port, transport: transport, geo: geo),
                                       direction: direction, verdict: verdict)
                        }
                    }
                }
            }
        }
    }

    @Test("Every field, comparison and value decides as before", arguments: MonitorCondition.Field.allCases)
    func sameAsBefore(field: MonitorCondition.Field) {
        let connections = Self.connections()
        var kept = 0
        for op in MonitorCondition.Operator.allCases {
            for text in Self.texts {
                let condition = MonitorCondition(field: field, op: op, text: text)
                var filter = MonitorFilter()
                filter.conditions = [MonitorCondition(), condition]
                let test = filter.test
                #expect((condition.test == nil) == condition.isEmpty)
                for c in connections {
                    let expected = acceptsAsBefore(condition, c)
                    #expect(test(c) == expected && condition.accepts(c) == expected, "\(op) \(text): \(c.id)")
                    kept += expected ? 1 : 0
                }
            }
        }
        #expect(kept > 0 && kept < connections.count * Self.texts.count * MonitorCondition.Operator.allCases.count)
    }

    @Test("All conditions have to hold")
    func together() {
        var filter = MonitorFilter()
        filter.conditions = [MonitorCondition(field: .application, text: "Zen"), MonitorCondition(field: .direction, text: "in")]
        let kept = Self.connections().filter(filter.test)
        #expect(!kept.isEmpty && kept.allSatisfy { $0.app.name == "Zen" && $0.direction == .incoming })
    }
}
