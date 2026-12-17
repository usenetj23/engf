import Testing
import Foundation
@testable import ENGFCore

private let now = Date(timeIntervalSince1970: 1_800_000_000)

private func normalPopulation(count: Int, seed: UInt64) -> [Connection] {
    var rng = SplitMix64(seed: seed)
    func gauss() -> Double {
        let u1 = max(rng.nextUnitDouble(), 1e-12), u2 = rng.nextUnitDouble()
        return (-2 * log(u1)).squareRoot() * cos(2 * .pi * u2)
    }
    func logNormal(median: Double, sigma: Double) -> Double { median * exp(sigma * gauss()) }
    var flows: [Connection] = []
    for i in 0..<count {
        let roll = rng.nextUnitDouble()
        let port: UInt16 = roll < 0.85 ? 443 : roll < 0.90 ? 80 : roll < 0.93 ? 5228 : roll < 0.95 ? 993 : roll < 0.98 ? 8443 : 8080
        let received = UInt64(min(2_000_000_000, logNormal(median: 40_000, sigma: 2.0)))
        let sent = UInt64(min(500_000_000, logNormal(median: 4_000, sigma: 1.5)))
        let chatty = rng.nextUnitDouble() < 0.05
        let connections = chatty ? 20 + rng.nextInt(below: 60) : 1 + rng.nextInt(below: 4)
        let span = connections > 1 ? min(80_000, logNormal(median: 400, sigma: 1.5)) : 0
        let app = AppIdentity(name: "App\(i % 17)", bundleID: "com.example.app\(i % 17)", path: "/Applications/App\(i % 17).app",
                              signing: CodeSigning(kind: .unsigned))
        let endpoint = Endpoint(host: "host\(i).example.net", ip: "198.51.\(100 + i / 250).\(i % 250 + 1)", port: port, transport: .tcp)
        flows.append(Connection(app: app, endpoint: endpoint, bytesSent: sent, bytesReceived: received, connectionCount: connections,
                                firstSeen: now.addingTimeInterval(-span - 10), lastSeen: now.addingTimeInterval(-10),
                                verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")))
    }
    return flows
}

private func outlier(host: String, port: UInt16, sent: UInt64, received: UInt64, count: Int, span: TimeInterval) -> Connection {
    let app = AppIdentity(name: "Odd", bundleID: "com.example.odd", path: "/Applications/Odd.app", signing: CodeSigning(kind: .unsigned))
    return Connection(app: app, endpoint: Endpoint(host: host, ip: "203.0.113.200", port: port, transport: .tcp),
                      bytesSent: sent, bytesReceived: received, connectionCount: count,
                      firstSeen: now.addingTimeInterval(-span), lastSeen: now,
                      verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
}

@Suite("Flow outlier calibration")
struct FlowOutlierTests {
    @Test("Two clear outliers in a few hundred ordinary flows are both flagged, with at most 1 percent false positives", arguments: [1, 2, 3, 4, 5])
    func syntheticPopulation(seed: Int) throws {
        let normal = normalPopulation(count: 320, seed: UInt64(seed) &* 0x9E37)
        let exfil = outlier(host: "drop.example.org", port: 443, sent: 3_000_000_000, received: 2_000, count: 1, span: 600)
        let beacon = outlier(host: "c2.example.org", port: 4444, sent: 40_000_000, received: 100, count: 4_000, span: 20_000)
        let flows = normal + [exfil, beacon]
        let vectors = flows.map { FlowFeatures.extract(from: $0).vector }
        let found = FlowOutlierDetector.detect(vectors: vectors)
        let flagged = Set(found.map(\.index))
        #expect(flagged.contains(flows.count - 2), "exfiltration flow flagged")
        #expect(flagged.contains(flows.count - 1), "beacon flow flagged")
        let falsePositives = flagged.filter { $0 < normal.count }.count
        #expect(Double(falsePositives) / Double(normal.count) <= 0.01)
        #expect(found.count <= FlowOutlierDetector.budget(count: flows.count))
    }

    @Test("A population without outliers flags at most its budget, and the same window always gives the same answer")
    func quietAndDeterministic() {
        let flows = normalPopulation(count: 500, seed: 77)
        let vectors = flows.map { FlowFeatures.extract(from: $0).vector }
        let a = FlowOutlierDetector.detect(vectors: vectors)
        #expect(a.count <= 5)
        #expect(Double(a.count) / 500 <= 0.01)
        #expect(a == FlowOutlierDetector.detect(vectors: vectors))
    }

    @Test("The library finds what the detector in Swift found, to the last bit", arguments: 1...12)
    func equalsTheReference(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        let vectors: [[Double]] = (0..<[40, 255, 256, 257, 900, 2_000][Int(seed) % 6]).map { _ in
            let far = random.nextUnitDouble() < 0.02 ? 15.0 : 0
            return [random.nextUnitDouble() * 9 + far, Double(random.nextInt(below: 4)), log1p(Double(random.nextInt(below: 3))), random.nextUnitDouble() + far / 3,
                    random.nextUnitDouble(), [443.0, 80, 53, 4444][random.nextInt(below: 4)] / 65_535, 5, Double(random.nextInt(below: 2)) + far]
        }
        let watched = vectors.map { _ in random.nextInt(below: 10) == 0 }
        let found = FlowOutlierDetector.detect(vectors: vectors, watchlistGeo: watched)
        #expect(found == ReferenceOutlierDetector.detect(vectors: vectors, watchlistGeo: watched))
        #expect(seed > 2 || !found.isEmpty)
    }

    @Test("The budget is 1 percent of the window, between 1 and 5")
    func budget() {
        #expect(FlowOutlierDetector.budget(count: 40) == 1)
        #expect(FlowOutlierDetector.budget(count: 300) == 3)
        #expect(FlowOutlierDetector.budget(count: 5_000) == 5)
    }

    @Test("Fewer flows than the minimum are never judged")
    func tooFew() {
        let vectors = normalPopulation(count: 39, seed: 1).map { FlowFeatures.extract(from: $0).vector }
        #expect(FlowOutlierDetector.detect(vectors: vectors).isEmpty)
    }

    @Test("Through the engine: info alone, warning when another finding of warning or more shares the host; blocked flows are no population")
    func engineSeverity() {
        let normal = normalPopulation(count: 120, seed: 9)
        let odd = outlier(host: "drop.example.org", port: 443, sent: 49_000_000, received: 20_000_000_000, count: 8, span: 3_000)
        let alone = SecurityAlertEngine.evaluate(connections: normal + [odd], now: now).filter { $0.kind == .mlAnomaly }
        #expect(alone.first { $0.entity == "drop.example.org" }?.severity == .info)

        var oddPort = odd
        oddPort.endpoint.port = 4444
        let combined = SecurityAlertEngine.evaluate(connections: normal + [oddPort], now: now)
        #expect(combined.first { $0.kind == .mlAnomaly && $0.entity == "drop.example.org" }?.severity == .warning)

        var blocked = odd
        blocked.verdict = Verdict(action: .deny, source: .modeDefault(.silentDeny), reason: "test")
        #expect(!SecurityAlertEngine.evaluate(connections: normal + [blocked], now: now).contains { $0.kind == .mlAnomaly && $0.entity == "drop.example.org" })
    }
}
