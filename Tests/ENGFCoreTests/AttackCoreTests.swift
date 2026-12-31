import Foundation
import Testing
@testable import ENGFCore

@Suite("Attack patterns against the reference") struct AttackCoreTests {
    private let start = Date(timeIntervalSinceReferenceDate: 800_000_000.3)

    private static let addresses = ["203.0.113.7", "203.0.113.8", "198.51.100.1", "2001:db8::1", "2001:DB8::1", "::", "0.0.0.0", "64:ff9b::cb00:7107", "64:ff9b::808:808",
                                    "8.8.8.8", "192.168.1.5", "fe80::1", "127.0.0.1", "224.0.0.1", "255.255.255.255", "", "nonsense", " 1.1.1.1", "::ffff:203.0.113.7"]
    private static let ports: [UInt16] = [22, 23, 3_389, 5_432, 5_900, 443, 80, 53, 853, 123, 0, 65_535]

    @Test("Days of passes find the same") func passes() {
        let met = (UInt64(1)...60).reduce(into: Set<String>()) { $0.formUnion(day(seed: $1)) }
        for kind in ["portScan", "bruteForce"] {
            for (isInbound, response) in [(true, "none"), (true, "scanner"), (false, "none"), (false, "rule")] { #expect(met.contains("\(kind) \(isInbound) \(response)")) }
        }
        #expect(met.isSuperset(of: ["connectionBurst false none", "exfiltrationBurst false none", "exfiltrationBurst false rule"]) && met.count == 11, "\(met)")
    }

    private func day(seed: UInt64) -> Set<String> {
        var random = SplitMix64(seed: seed)
        func below(_ count: Int) -> Int { random.nextInt(below: count) }
        func one<T>(_ values: [T]) -> T { values[below(values.count)] }
        let new = PatternEngine(policy: AutoBlockPolicy(enabled: seed % 4 > 0, ttlSeconds: seed % 3 == 0 ? 60 : 900))
        var old = ReferenceAttackPass(), rows: [String: Connection] = [:], time = 0.0
        var newLedger = OffenseLedger(), oldLedger = ReferenceOffenseLedger()
        var seen: Set<String> = []
        for round in 0..<60 {
            time += one([1, 5, 30, 400, round % 20 == 19 ? 50_000 : 10])
            let focus = one(Self.addresses), direction: TrafficDirection = below(3) == 0 ? .incoming : .outgoing
            for _ in 0..<below(30) {
                let ip = below(3) == 0 ? one(Self.addresses) : focus, port = below(3) == 0 ? UInt16(below(3_000)) : one(Self.ports)
                let id = "\(ip)|\(port)|\(direction)", last = start.addingTimeInterval(time - Double(below(40)))
                var c = rows[id] ?? make(id, ip: ip, port: port, direction: direction, first: last.addingTimeInterval(-Double(one([0, 0, 0, 59, 61, 5_000]))), &random)
                c.lastSeen = below(400) == 0 ? Date(timeIntervalSinceReferenceDate: .nan) : last
                c.connectionCount += one([0, 0, 1, 3, 25, 110]); c.bytesSent += one([0, 0, 1_000, 60 << 20, 90 << 20, 250 << 20])
                if below(60) == 0 { c.connectionCount = below(3); c.bytesSent = 5 }
                if below(30) == 0 { c.verdict = Verdict(action: below(2) == 0 ? .deny : .allow, source: .modeDefault(.alert), reason: "test") }
                rows[id] = c
            }
            if below(8) == 0, let id = rows.keys.min() { rows[id] = nil; new.forgetConnections([id]); old.cursors[id] = nil }
            if below(6) == 0, let id = rows.keys.max() { new.skip(40, of: id); old.cursors[id]?.count += 40 }
            if below(40) == 0 { rows = [:]; new.forgetConnections(nil); old.cursors = [:] }

            let now = start.addingTimeInterval(time), isSettling = below(6) == 0
            let window = rows.values.filter { !($0.lastSeen < now.addingTimeInterval(-86_400)) }.sorted { ($0.lastSeen.timeIntervalSinceReferenceDate, $0.id) < ($1.lastSeen.timeIntervalSinceReferenceDate, $1.id) }
            let (found, dropped) = new.pass(ConnectionMoves(ConnectionList(window.reversed())), now: now, isSettling: isSettling)
            let expected = old.pass(window, known: Set(rows.keys), now: now, blocks: new.policy.enabled, ttl: new.policy.ttlSeconds, isSettling: isSettling)
            #expect(new.confirmedPatterns.map(text) == old.engine.confirmedPatterns.map(text))
            #expect(found.map { "\($0.pattern.kind)|\($0.pattern.entity)|\($0.first)|\($0.last)|\($0.isLasting)" }
                == expected.new.map { "\($0.pattern.kind)|\($0.pattern.entity)|\($0.pattern.firstSeen)|\($0.pattern.lastSeen)|\($0.isLasting)" })
            #expect(dropped == expected.settled)
            #expect(new.confirmedPatterns.map(\.isFresh) == expected.fresh && new.confirmedPatterns.map { $0.severity == .critical } == expected.critical)
            #expect(new.confirmedPatterns.map { $0.response == .rule } == expected.blocked && new.confirmedPatterns.map { $0.response == .scanner } == expected.scanners)
            for (new, old) in zip(found, expected.new) {
                newLedger.record(new.pattern.kind, entity: new.pattern.entity, first: new.first, last: new.last, isLasting: new.isLasting)
                _ = oldLedger.record(old.pattern, floorProtected: old.isLasting, at: old.pattern.lastSeen)
            }
            #expect(String(describing: newLedger.offenses.sorted { $0.key < $1.key }) == String(describing: oldLedger.offenses.sorted { $0.key < $1.key }))
            for pattern in new.confirmedPatterns {
                let later = now.addingTimeInterval(Double(below(8)) * 86_400), answer = newLedger.response(to: pattern.kind, entity: pattern.entity, base: 900, at: later)
                let tier = oldLedger.tier(kind: pattern.kind.rawValue, entity: pattern.entity, at: later)
                #expect(answer.tier == tier && answer.seconds == oldLedger.ttl(baseTtl: 900, tier: max(1, tier)))
            }
            seen.formUnion(new.confirmedPatterns.map { "\($0.kind) \($0.isInbound) \($0.response)" })
        }
        return seen
    }

    private func make(_ id: String, ip: String, port: UInt16, direction: TrafficDirection, first: Date, _ random: inout SplitMix64) -> Connection {
        let geo = [nil, nil, GeoLocation(country: "Iran", countryCode: "IR", latitude: 0, longitude: 0), .local][random.nextInt(below: 4)]
        let endpoint = Endpoint(host: nil, ip: ip, port: direction == .incoming ? 50_000 : port, transport: random.nextInt(below: 6) == 0 ? .udp : .tcp,
                                geo: geo, onLocalSubnet: random.nextInt(below: 10) == 0, localPort: port)
        return Connection(id: id, app: AppIdentity(name: "Tool", path: "/tool", signing: CodeSigning(kind: .unsigned)), endpoint: endpoint, direction: direction, connectionCount: 0, firstSeen: first,
                          verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
    }

    private func text(_ p: ThreatPattern) -> String {
        "\(p.kind)|\(p.entity)|\(p.detail)|\(p.firstSeen)|\(p.lastSeen)|\(p.occurrences)|\(p.isInbound)|\(p.servicePort ?? 0)"
    }

    private func text(_ p: ReferenceThreatPattern) -> String {
        "\(p.kind)|\(p.entity)|\(p.detail)|\(p.firstSeen)|\(p.lastSeen)|\(p.occurrences)|\(p.isInbound == true)|\(p.servicePort ?? 0)"
    }

    static let twins = ["lzb6d7mn25rwm.example.net", "jyizljesrif2j.example.net"].map { "com.example.tool|\($0)|443|tcp|outgoing" }

    private func burst(quiet: (count: Int, sent: UInt64), loud: (Int) -> (count: Int, sent: UInt64)) -> [ThreatPattern] {
        #expect(FlowTraffic.key(Self.twins[0]) == FlowTraffic.key(Self.twins[1]))
        let new = PatternEngine()
        var old = ReferenceAttackPass(), rates = ConnectionRateTracker(), opened: [Int] = []
        for pass in 0..<6 {
            let now = start.addingTimeInterval(Double(pass) * 5)
            let window = zip(Self.twins, ["203.0.113.7", "203.0.113.8"]).enumerated().map { place, twin in
                let (count, sent) = place == 0 ? quiet : loud(pass)
                return Connection(id: twin.0, app: AppIdentity(name: "Tool", bundleID: "com.example.tool", path: "/tool", signing: CodeSigning(kind: .unsigned)),
                                  endpoint: Endpoint(host: nil, ip: twin.1, port: 443, transport: .tcp), direction: .outgoing, bytesSent: sent, connectionCount: count,
                                  firstSeen: start.addingTimeInterval(-9_000), lastSeen: now, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
            }
            let moves = ConnectionMoves(ConnectionList(window.reversed()))
            _ = new.pass(moves, now: now)
            _ = old.pass(window, known: Set(Self.twins), now: now, blocks: true, ttl: 900, isSettling: false)
            #expect(new.confirmedPatterns.map(text) == old.engine.confirmedPatterns.map(text))
            opened.append(rates.feed(moves, seconds: 60).count)
        }
        #expect(opened == [1] + (1..<6).map { loud($0).count > loud($0 - 1).count ? 1 : 0 })
        return new.confirmedPatterns
    }

    @Test func aTwinNeitherHidesNorMakesABurst() {
        let real = burst(quiet: (900, 10)) { ($0 + 1, UInt64($0) * 90 << 20) }
        #expect(real.map(\.kind) == [.exfiltrationBurst] && real.first?.entity == "203.0.113.8" && real.first?.response == .rule)
        #expect(burst(quiet: (1, 10)) { _ in (1, 300 << 20) }.isEmpty)
    }

    @Test func skippedConnectionsAreNoOpenings() {
        var random = SplitMix64(seed: 1), rates = ConnectionRateTracker()
        var row = make("app|a.example|443|tcp|outgoing", ip: "203.0.113.7", port: 443, direction: .outgoing, first: start, &random)
        row.lastSeen = start; row.connectionCount = 5
        _ = rates.feed(ConnectionMoves(ConnectionList([row])), seconds: 60)
        row.connectionCount = 5_005
        rates.skip(4_999, of: row.id)
        _ = rates.feed(ConnectionMoves(ConnectionList([row])), seconds: 60)
        let policy = ConnectionRatePolicy(mode: .warn, maxConnections: ConnectionRatePolicy.connectionRange.lowerBound)
        #expect(rates.evaluate(app: row.app.id, policy: policy, now: start).isEmpty)
        row.connectionCount = 10_005
        _ = rates.feed(ConnectionMoves(ConnectionList([row])), seconds: 60)
        #expect(rates.evaluate(app: row.app.id, policy: policy, now: start).map(\.kind) == [.rate])
    }

    @Test func addressesAreProtectedAlike() {
        for address in Self.addresses + ["\t8.8.8.8 ", "\u{200b}8.8.8.8", "10.1.2.3", "fd00::1", "caf\u{e9}", "9.9.9.9", "64:ff9b::909:909", "169.254.1.1"] {
            #expect(AttackPatternGuard.isProtected(entity: address) == ReferencePatternGuard.isProtected(entity: address), "\(address)")
            #expect(AttackPatternGuard.isWellKnownService(address) == ReferencePatternGuard.isWellKnownService(address), "\(address)")
        }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_FINDING_TIMES"] == "1")) func times() {
        var random = SplitMix64(seed: 1)
        let window = (0..<20_000).map { n in
            make("app|host\(n).example|443|tcp|outgoing", ip: "203.0.\(n / 250).\(n % 250)", port: 443, direction: .outgoing, first: start.addingTimeInterval(Double(n)), &random)
        }
        let list = ConnectionList(window.reversed()), known = Set(window.map(\.id)), now = start.addingTimeInterval(20_000), clock = ContinuousClock()
        let new = PatternEngine()
        var old = ReferenceAttackPass()
        for pass in ["first", "next"] {
            let b = clock.measure { _ = new.pass(ConnectionMoves(list), now: now) }
            let a = clock.measure { _ = old.pass(window, known: known, now: now, blocks: true, ttl: 900, isSettling: false) }
            print("TIME \(pass) pass, 20,000 connections: new \(b), old \(a)")
        }
    }
}
