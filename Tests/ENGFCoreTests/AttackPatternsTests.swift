import Foundation
import Testing
@testable import ENGFCore

@Suite("AttackPatterns")
struct AttackPatternsTests {
    private let t = Date(timeIntervalSince1970: 1_800_000_000)
    private func at(_ offset: TimeInterval) -> Date { t.addingTimeInterval(offset) }

    @Test("Each kind of pattern has its sentence") func sentences() throws {
        let ip = "198.51.100.7", engine = PatternEngine()
        let scan = try #require(engine.take(movedConnection(ip, port: 23, count: 25, at: at(0))).first)
        #expect(scan.detail == "25 connection attempts to port 23 with 198.51.100.7 within 60s" && scan.servicePort == 23 && scan.severity == .critical)
        #expect(scan.kind.storedReason(entity: ip, detail: scan.detail).hasPrefix("Brute force on 198.51.100.7: 25"))
        for port in 1...11 { _ = engine.take(movedConnection("192.0.2.1", port: UInt16(port), at: at(100 + Double(port)))) }
        let ports = try #require(engine.take(movedConnection("192.0.2.1", port: 12, at: at(115))).first)
        #expect(ports.detail == "12 distinct destination ports probed from 192.0.2.1 within 60s" && ports.occurrences == 12)
        #expect(ports.firstSeen == at(101) && ports.lastSeen == at(115) && ports.severity == .warning && !ports.isInbound)
        let burst = try #require(engine.take(movedConnection("192.0.2.2", count: 120, at: at(200))).first)
        #expect(burst.detail == "120 connections from 192.0.2.2 within 60s")
        let parts = (0..<3).map { movedConnection("192.0.2.3", sent: 70 << 20, at: at(300 + Double($0))) }
        let upload = try #require(engine.take(parts[0], parts[1], parts[2]).first)
        #expect(upload.detail == "210 MB sent from 192.0.2.3 across 3 outbound events within 60s" && upload.occurrences == 3)
        #expect(engine.confirmedPatterns.count == 4)
    }

    @Test("A pattern is new once, and refreshed in silence after that") func newOnce() {
        let engine = PatternEngine()
        #expect(engine.take(movedConnection("203.0.113.9", count: 100, at: at(0))).count == 1)
        #expect(engine.take(movedConnection("203.0.113.9", count: 5, at: at(1))).isEmpty)
        #expect(engine.confirmedPatterns.map(\.occurrences) == [105])
        #expect(engine.take(movedConnection("203.0.113.9", port: 3_389, count: 20, at: at(200))).map(\.kind) == [.bruteForce])
    }

    @Test("What is blocked follows the user's setting") func responses() {
        let connections = [movedConnection("198.51.100.8", port: 3_389, count: 20, at: at(0)), movedConnection("198.51.100.9", port: 22, count: 20, at: at(1)),
                           movedConnection("198.51.100.10", port: 22, count: 20, direction: .incoming, at: at(2))]
        for (isOn, expected) in [(true, [ThreatPattern.Response.rule, .none, .scanner]), (false, [.none, .none, .none])] {
            let engine = PatternEngine(policy: AutoBlockPolicy(enabled: isOn))
            _ = engine.take(connections[0], connections[1], connections[2])
            #expect(engine.confirmedPatterns.map(\.response) == expected)
            #expect(engine.confirmedPatterns.map(\.isInbound) == [false, false, true])
        }
    }

    @Test("Connections told late do not count, and forgotten ones start again") func skippedAndForgotten() {
        let engine = PatternEngine()
        var c = movedConnection("198.51.100.8", count: 60, at: at(0))
        #expect(engine.take(c).isEmpty)
        engine.skip(300, of: c.id)
        c.connectionCount = 390
        #expect(engine.take(c).isEmpty)
        c.connectionCount = 400
        #expect(engine.take(c).map(\.occurrences) == [100])
        engine.forgetConnections([c.id])
        c.connectionCount = 7
        _ = engine.take(c)
        engine.forgetConnections(nil)
        _ = engine.take(c)
        #expect(engine.confirmedPatterns.map(\.occurrences) == [114])
    }
}
