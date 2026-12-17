import Foundation
import Testing
@testable import ENGFCore

@Suite("Detectors against the reference") struct DetectorDifferentialTests {
    @Test("The library finds what the detectors in Swift found", arguments: UInt64(1)...12)
    func equalsTheReference(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        patterns(&random)
        rates(&random)
        metabolism(&random)
    }

    private func date(_ seconds: Double) -> Date { Date(timeIntervalSinceReferenceDate: 800_000_000.3 + seconds) }

    private func patterns(_ random: inout SplitMix64) {
        let cap = [4_096, 30, 1, 0][random.nextInt(below: 4)], weight = 1 + 2 * random.nextInt(below: 2)
        var scan = PortScanDetector(window: 20, minDistinctPorts: 6, maxStoredEvents: cap, systemPortWeight: weight)
        var oldScan = ReferencePortScanDetector(window: 20, minDistinctPorts: 6, maxStoredEvents: cap, systemPortWeight: weight)
        var burst = ConnectionBurstDetector(window: 20, minConnections: 15, maxStoredEvents: cap)
        var oldBurst = ReferenceConnectionBurstDetector(window: 20, minConnections: 15, maxStoredEvents: cap)
        var guessing = BruteForceDetector(window: 20, minAttempts: 5, maxStoredEvents: cap)
        var oldGuessing = ReferenceBruteForceDetector(window: 20, minAttempts: 5, maxStoredEvents: cap)
        var upload = ExfiltrationDetector(window: 20, minBytes: 9_000_000, maxStoredEvents: cap)
        var oldUpload = ReferenceExfiltrationDetector(window: 20, minBytes: 9_000_000, maxStoredEvents: cap)
        let addresses = ["203.0.113.7", "2001:db8::1", "caf\u{e9}", "cafe\u{301}", ""]
        let ports: [UInt16] = [22, 23, 80, 443, 1_023, 1_024, 3_389, 5_432, 8_080, 9_000, 0, 65_535]
        var time = 0.0, found = 0
        for step in 0..<600 {
            time += Double(random.nextInt(below: 8)) / 4
            let late = random.nextInt(below: 10) == 0 ? Double(random.nextInt(below: 60)) : 0
            let now = random.nextInt(below: 200) == 0 ? Date(timeIntervalSinceReferenceDate: .nan) : date(time - late)
            let ip = addresses[random.nextInt(below: addresses.count)], port = ports[random.nextInt(below: ports.count)]
            let count = random.nextInt(below: 5) - 1
            let bytes = [0, 1, 1_000_000, 5_000_000, UInt64.max / 2][random.nextInt(below: step > 400 ? 5 : 4)]
            let direction: TrafficDirection = random.nextInt(below: 5) == 0 ? .incoming : .outgoing
            let new = [scan.observe(ip: ip, servicePort: port, now: now, count: count), burst.observe(ip: ip, now: now, count: count),
                       guessing.observe(ip: ip, servicePort: port, now: now, count: count), upload.observe(ip: ip, bytes: bytes, direction: direction, now: now)]
            let old = [oldScan.observe(ip: ip, servicePort: port, now: now, count: count), oldBurst.observe(ip: ip, now: now, count: count),
                       oldGuessing.observe(ip: ip, servicePort: port, now: now, count: count),
                       oldUpload.observe(ip: ip, bytes: bytes, direction: direction, now: now)]
            #expect(String(describing: new) == String(describing: old))
            found += new.compactMap(\.self).count
            if random.nextInt(below: 150) == 0 {
                var copy = burst
                for _ in 0..<20 { _ = copy.observe(ip: ip, now: date(time), count: 3) }
                scan.reset(); oldScan.reset(); upload.reset(); oldUpload.reset()
            }
        }
        #expect(cap < 30 || found > 0)
    }

    private func rates(_ random: inout SplitMix64) {
        var new = ConnectionRateTracker(), old = ReferenceConnectionRateTracker()
        let hosts = (0..<90).map { "198.51.100.\($0)" } + (0..<30).map { "10.0.0.\($0)" } + (0..<30).map { "2001:db8:0:\($0 % 2)::\($0 + 1)" }
            + ["127.0.0.1", "nonsense", "::ffff:10.0.0.3"]
        var time = 0.0, kinds: Set<ConnectionRateFinding.Kind> = []
        for round in 0..<120 {
            let app = ["app", "\u{e9}", "e\u{301}", "other"][random.nextInt(below: 4)]
            let shape = random.nextInt(below: 5), host = hosts[random.nextInt(below: hosts.count)]
            let port: UInt16 = [22, 443, 80, 5_000][random.nextInt(below: 4)]
            if shape == 3 {
                new.observe(app: app, ip: host, port: 21, at: date(time))
                old.observe(app: app, ip: host, port: 21, at: date(time))
            }
            for i in 0..<[5, 60, 90, 300, 30][shape] {
                time += Double(random.nextInt(below: 3)) / 16
                let at = date(time - Double(random.nextInt(below: 20) == 0 ? 40 : 0))
                let ip = shape == 1 || shape == 3 ? host : shape == 2 ? hosts[i] : hosts[random.nextInt(below: hosts.count)]
                let to = shape == 1 ? UInt16(1_000 + random.nextInt(below: 60)) : shape == 3 ? UInt16(2_000 + i) : port
                let count = random.nextInt(below: 6) - 1
                new.observe(app: app, ip: ip, port: to, count: count, at: at)
                old.observe(app: app, ip: ip, port: to, count: count, at: at)
            }
            if round % 40 == 39 {
                for i in 0..<300 {
                    let name = "filler\(random.nextInt(below: 400))", at = date(time + Double(i % 3))
                    new.observe(app: name, ip: "192.0.2.1", port: 1, at: at)
                    old.observe(app: name, ip: "192.0.2.1", port: 1, at: at)
                }
            }
            #expect(new.trackedApps == old.trackedApps)
            let policy = ConnectionRatePolicy(mode: random.nextInt(below: 3) == 0 ? .warn : .off, maxConnections: 60,
                                              windowSeconds: [10, 30, 60, 300][random.nextInt(below: 4)], detectsScans: random.nextInt(below: 4) > 0)
            var copy = new
            let found = new.evaluate(app: app, policy: policy, now: date(time))
            #expect(found == old.evaluate(app: app, policy: policy, now: date(time)))
            #expect(copy.evaluate(app: app, policy: policy, now: date(time)) == found, "a copy made before keeps its events")
            kinds.formUnion(found.map(\.kind))
            if random.nextInt(below: 20) == 0 { new.forget(app: app); old.forget(app: app) }
            if random.nextInt(below: 60) == 0 { new.reset(); old.reset() }
        }
        #expect(kinds == [.rate, .portScan, .hostSweep])
    }

    private func metabolism(_ random: inout SplitMix64) {
        let new = FlowDNAStore(minBaselineFlows: 12, maxProcesses: 4, alertCooldown: 200)
        let old = ReferenceFlowDNAStore(minBaselineFlows: 12, maxProcesses: 4, alertCooldown: 200)
        let names = ["Mail", "MAIL", "\u{c9}t\u{e9}", "E\u{301}te\u{301}", "Zed", "Browser", "Late", "Later"]
        var connections: [Connection] = [], found = 0
        for round in 0..<220 {
            let time = Double(round * 10), name = names[random.nextInt(below: round < 60 ? 6 : 8)]
            let isUpload = random.nextInt(below: 220) < round, host = isUpload ? "drop.example" : "site\(random.nextInt(below: 9)).example"
            connections.append(Connection(app: AppIdentity(name: name, path: "/\(name)", signing: CodeSigning(kind: .unsigned)),
                                          endpoint: Endpoint(host: random.nextInt(below: 6) == 0 ? nil : host, ip: "192.0.2.\(random.nextInt(below: 9))", port: UInt16(round), transport: .tcp),
                                          bytesSent: isUpload ? 4_000_000 : 300, bytesReceived: isUpload ? 10 : 9_000, connectionCount: random.nextInt(below: 7),
                                          firstSeen: date(time - Double(random.nextInt(below: 50))), lastSeen: date(time), verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "")))
            for i in connections.indices where random.nextInt(below: 6) == 0 {
                let falls = random.nextInt(below: 12) == 0
                connections[i].connectionCount = max(0, connections[i].connectionCount + (falls ? -2 : random.nextInt(below: 4)))
                connections[i].bytesSent += UInt64(random.nextInt(below: 2_000))
                if random.nextInt(below: 90) == 0 { connections[i].bytesReceived = .max }
                connections[i].lastSeen = date(time + Double(random.nextInt(below: 9)))
            }
            if connections.count > 60 { connections.removeFirst(20) }
            let a = new.observe(connections, now: date(time)), b = old.observe(connections, now: date(time))
            found += a.count
            #expect(a.map(\.message) == b.map(\.message) && a.map(\.firedAt) == b.map(\.firedAt) && a.map(\.score) == b.map(\.score))
            #expect(zip(a, b).allSatisfy { isSame($0.baseline, $1.baseline) && isSame($0.live, $1.live) })
            #expect(isSame(FlowDNA.profile(for: connections), reference(connections)))
            switch random.nextInt(below: 30) {
            case 0: #expect(new.rebaseline(process: name) == old.rebaseline(process: name))
            case 1: new.dismiss(process: name); old.dismiss(process: name)
            case 2: new.reset(process: name); old.reset(process: name)
            case 3:
                let kept = Set(connections.prefix(30).map(\.id))
                new.forgetConnections(before: date(time - 5), historyCount: 40) { kept.contains($0) }
                old.forgetConnections(before: date(time - 5), historyCount: 40) { kept.contains($0) }
            case 4 where round > 150: new.resetAll(); old.resetAll()
            default: break
            }
            #expect(new.cursorCount == old.cursorCount)
            let x = new.status, y = old.status
            #expect(x.baselined == y.baselined && x.learning == y.learning && x.tracking == y.tracking)
            for name in names {
                #expect(new.isDismissed(process: name) == old.isDismissed(process: name))
                let x = new.baseline(for: name), y = old.baseline(for: name)
                #expect((x == nil) == (y == nil))
                if let x, let y { #expect(isSame(x, y)) }
            }
        }
        #expect(found > 0)
    }

    private func reference(_ connections: [Connection]) -> FlowDNA {
        var all = ReferenceFlowMetabolism()
        for c in connections {
            all.addWindow(flows: c.connectionCount, bytesOut: Int64(truncatingIfNeeded: c.bytesSent), bytesIn: Int64(truncatingIfNeeded: c.bytesReceived),
                          destination: c.endpoint.displayHost, firstSeen: c.firstSeen, lastSeen: c.lastSeen, previousLastSeen: nil)
        }
        return all.profile()
    }

    private func isSame(_ a: FlowDNA, _ b: FlowDNA) -> Bool {
        var aligned = a
        aligned.destEntropy = b.destEntropy
        return aligned == b && abs(a.destEntropy - b.destEntropy) < 1e-9
    }
}
