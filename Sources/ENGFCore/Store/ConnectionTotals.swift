import ENGFRust
import Foundation

public final class ConnectionTotals {
    public struct Total: Sendable, Hashable {
        public var app: AppIdentity
        public var host: String?
        public var lastSeen: Date
        public var bytesSent: UInt64, bytesReceived: UInt64
        public var connections: Int, denied: Int
        public var flows: Int, deniedFlows: Int
        public var isLive: Bool
    }

    public struct RuleTotal: Sendable, Hashable {
        public var rule: UUID
        public var lastSeen: Date
        public var bytesSent: UInt64, bytesReceived: UInt64
        public var connections: Int, flows: Int
    }

    private let totals = engf_totals_new()
    var handle: OpaquePointer! { totals }
    private var ruleNumbers: [UUID: UInt32] = [:]
    private var rules: [UUID] = []
    private var appNumbers: [String: UInt32] = [:]
    private var apps: [(app: AppIdentity, lastSeen: Date)] = []
    private var hostNumbers: [String: UInt32] = [:]
    private var hosts: [String] = []
    private var peers = Numbering(), places = Numbering(), countries = Numbering(), addresses = Numbering(), transports = Numbering()

    private struct Numbering {
        private(set) var known: [String: UInt32] = [:]
        mutating func number(of text: String) -> UInt32 {
            if let number = known[text] { return number }
            let number = UInt32(known.count)
            known[text] = number
            return number
        }
    }
    private var wanted: [HostList: [Bool]] = [:]

    public enum HostList: Sendable { case trackers, aiProviders }

    public init() {}
    deinit { engf_totals_free(totals) }

    public var count: Int { engf_totals_count(totals) }

    public var isMostlyForgotten: Bool { addresses.known.count + peers.known.count > 4 * count + 20_000 }

    public func put(_ connections: some Sequence<Connection>) {
        let flows = connections.map { c in
            let place = c.endpoint.geo.flatMap { $0.isLocal ? nil : $0 }
            return EngfTotalsFlow(key: ConnectionKey.of(c.id), stored: FlowTraffic.key(c.id), last: c.lastSeen.timeIntervalSinceReferenceDate,
                           first: c.firstSeen.timeIntervalSinceReferenceDate, sent: c.bytesSent, received: c.bytesReceived,
                           count: UInt64(max(0, c.connectionCount)), refused: UInt64(c.attemptsRefused), app: number(of: c.app, seen: c.lastSeen), host: c.endpoint.host.map(number(of:)) ?? .max,
                           rule: c.verdict.matchedRuleID.map(number(of:)) ?? .max,
                           peer: c.endpoint.displayHost.isEmpty ? .max : peers.number(of: c.endpoint.displayHost),
                           place: place.map { places.number(of: $0.id) } ?? .max, country: place.map { countries.number(of: $0.countryCode) } ?? .max,
                           port: transports.number(of: c.endpoint.transport.title) << 16 | UInt32(c.servicePort),
                           address: c.endpoint.ip.isEmpty ? .max : addresses.number(of: c.endpoint.ip),
                           denied: c.isDenied, live: c.isLive, outgoing: c.direction == .outgoing,
                           local: c.endpoint.isOnLocalNetwork, loopback: ListeningSocket.isLoopback(c.endpoint.ip), at_least: c.isRefusedAtLeast)
        }
        engf_totals_put(totals, flows, flows.count)
    }

    public func remove(ids: some Sequence<String>) {
        let keys = ids.map(ConnectionKey.of)
        engf_totals_remove(totals, keys, keys.count)
    }

    public func removeAll() {
        engf_totals_clear(totals)
        (ruleNumbers, rules) = ([:], [])
        (peers, places, countries, addresses, transports) = (Numbering(), Numbering(), Numbering(), Numbering(), Numbering())
        (appNumbers, apps, hostNumbers, hosts, wanted) = ([:], [], [:], [], [:])
    }

    public func byApplication() -> [Total] { read(apps.count) { engf_totals_by_app(totals, $0, $1) }.map(total) }

    public func byRule() -> [RuleTotal] {
        read(rules.count) { engf_totals_by_rule(totals, $0, $1) }.map {
            RuleTotal(rule: rules[Int($0.app)], lastSeen: Date(timeIntervalSinceReferenceDate: $0.last), bytesSent: $0.sent, bytesReceived: $0.received,
                      connections: Int($0.count), flows: Int($0.flows))
        }
    }

    private func read(_ room: Int, _ write: (UnsafeMutablePointer<EngfTotal>?, Int) -> Int) -> [EngfTotal] {
        [EngfTotal](unsafeUninitializedCapacity: room) { buffer, filled in filled = min(room, write(buffer.baseAddress, room)) }
    }

    public func byHost(_ list: HostList, since: Date, isWanted: (String) -> Bool) -> [Total] {
        let known = self.wanted[list] ?? []
        let wanted = known + hosts[known.count...].map(isWanted)
        self.wanted[list] = wanted
        func read(_ room: Int) -> (needed: Int, found: [EngfTotal]) {
            var needed = 0
            let found = [EngfTotal](unsafeUninitializedCapacity: room) { buffer, filled in
                needed = engf_totals_by_host(totals, since.timeIntervalSinceReferenceDate, wanted, wanted.count, buffer.baseAddress, room)
                filled = min(needed, room)
            }
            return (needed, found)
        }
        var (needed, found) = read(1_024)
        if needed > found.count { (needed, found) = read(needed) }
        return found.map(total)
    }

    private func total(_ t: EngfTotal) -> Total {
        Total(app: apps[Int(t.app)].app, host: t.host == .max ? nil : hosts[Int(t.host)], lastSeen: Date(timeIntervalSinceReferenceDate: t.last),
              bytesSent: t.sent, bytesReceived: t.received, connections: Int(t.count), denied: Int(t.denied), flows: Int(t.flows), deniedFlows: Int(t.denied_flows), isLive: t.live)
    }

    private func number(of app: AppIdentity, seen: Date) -> UInt32 {
        if let number = appNumbers[app.id] {
            if seen >= apps[Int(number)].lastSeen { apps[Int(number)] = (app, seen) }
            return number
        }
        let number = UInt32(apps.count)
        appNumbers[app.id] = number
        apps.append((app, seen))
        return number
    }

    private func number(of rule: UUID) -> UInt32 {
        if let number = ruleNumbers[rule] { return number }
        let number = UInt32(rules.count)
        ruleNumbers[rule] = number
        rules.append(rule)
        return number
    }

    private func number(of host: String) -> UInt32 {
        if let number = hostNumbers[host] { return number }
        let number = UInt32(hosts.count)
        hostNumbers[host] = number
        hosts.append(host)
        return number
    }
}
