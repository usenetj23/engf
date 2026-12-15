import Foundation
import Testing
@testable import ENGFCore

@Suite("Connection rates and scans from this Mac")
struct ConnectionRatesTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private func policy(_ mode: ConnectionRateMode = .warn, max: Int = 10, window: Int = 60, scans: Bool = false) -> ConnectionRatePolicy {
        ConnectionRatePolicy(mode: mode, maxConnections: max, windowSeconds: window, detectsScans: scans)
    }

    @Test("Everything is off by default, and odd stored values are clamped or fall back")
    func defaults() throws {
        #expect(!ConnectionRatePolicy().isActive && AppSettings().connectionRates == ConnectionRatePolicy())
        #expect(ConnectionRatePolicy(maxConnections: 1, windowSeconds: 7, blockMinutes: 99_999).maxConnections == 10)
        #expect(ConnectionRatePolicy(maxConnections: 1, windowSeconds: 7, blockMinutes: 99_999).windowSeconds == 60)
        #expect(ConnectionRatePolicy(blockMinutes: 99_999).blockMinutes == 1_440)
        let decoded = try JSONDecoder().decode(ConnectionRatePolicy.self, from: Data(#"{"mode":"nonsense"}"#.utf8))
        #expect(decoded == ConnectionRatePolicy())
        let old = try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8))
        #expect(!old.connectionRates.isActive && !old.inspectionBlocksMismatch)
    }

    @Test("More than the limit inside the window is one finding, then the count starts over")
    func rate() {
        var tracker = ConnectionRateTracker()
        for i in 0 ..< 10 { tracker.observe(app: "a", ip: "203.0.113.\(i)", port: 443, at: t0.addingTimeInterval(Double(i))) }
        #expect(tracker.evaluate(app: "a", policy: policy(), now: t0.addingTimeInterval(10)).isEmpty, "exactly the limit is allowed")
        tracker.observe(app: "a", ip: "203.0.113.50", port: 443, count: 2, at: t0.addingTimeInterval(11))
        let found = tracker.evaluate(app: "a", policy: policy(), now: t0.addingTimeInterval(11))
        #expect(found.map(\.kind) == [.rate] && found.first?.count == 12)
        #expect(tracker.evaluate(app: "a", policy: policy(), now: t0.addingTimeInterval(12)).isEmpty, "fires once per burst")
    }

    @Test("Connections older than the window do not count")
    func windowSlides() {
        var tracker = ConnectionRateTracker()
        for i in 0 ..< 8 { tracker.observe(app: "a", ip: "203.0.113.1", port: 443, at: t0.addingTimeInterval(Double(i))) }
        for i in 0 ..< 8 { tracker.observe(app: "a", ip: "203.0.113.1", port: 443, at: t0.addingTimeInterval(100 + Double(i))) }
        #expect(tracker.evaluate(app: "a", policy: policy(), now: t0.addingTimeInterval(108)).isEmpty)
        #expect(tracker.evaluate(app: "a", policy: policy(window: 300), now: t0.addingTimeInterval(108)).first?.count == nil,
                "the longer window only sees what was kept after pruning")
    }

    @Test("A program is counted on its own, and an Off policy finds nothing")
    func perApp() {
        var tracker = ConnectionRateTracker()
        tracker.observe(app: "a", ip: "203.0.113.1", port: 443, count: 8, at: t0)
        tracker.observe(app: "b", ip: "203.0.113.1", port: 443, count: 8, at: t0)
        #expect(tracker.evaluate(app: "a", policy: policy(), now: t0).isEmpty)
        #expect(tracker.evaluate(app: "b", policy: policy(.off), now: t0).isEmpty)
    }

    @Test("The rate finding names the busiest host")
    func topHost() {
        var tracker = ConnectionRateTracker()
        tracker.observe(app: "a", ip: "203.0.113.9", port: 443, count: 30, at: t0)
        tracker.observe(app: "a", ip: "203.0.113.8", port: 443, count: 5, at: t0)
        let found = tracker.evaluate(app: "a", policy: policy(), now: t0)
        #expect(found.first?.topHost == "203.0.113.9" && found.first?.topHostCount == 30)
    }

    @Test("Many ports of one host is a scan; repeats of one port are not")
    func portScan() {
        var tracker = ConnectionRateTracker()
        for _ in 0 ..< 50 { tracker.observe(app: "a", ip: "192.168.1.5", port: 22, at: t0) }
        #expect(tracker.evaluate(app: "a", policy: policy(.off, scans: true), now: t0).isEmpty)
        for port in 1 ... 18 { tracker.observe(app: "a", ip: "192.168.1.5", port: UInt16(port + 1_000), at: t0.addingTimeInterval(1)) }
        #expect(tracker.evaluate(app: "a", policy: policy(.off, scans: true), now: t0.addingTimeInterval(2)).isEmpty, "port 22 plus 18 others is 19")
        tracker.observe(app: "a", ip: "192.168.1.5", port: 2_000, at: t0.addingTimeInterval(3))
        let found = tracker.evaluate(app: "a", policy: policy(.off, scans: true), now: t0.addingTimeInterval(3))
        #expect(found.map(\.kind) == [.portScan] && found.first?.subject == "192.168.1.5" && found.first?.count == 20)
    }

    @Test("Passive FTP data ports of a server with a control session are not a scan")
    func passiveFTP() {
        var tracker = ConnectionRateTracker()
        tracker.observe(app: "a", ip: "203.0.113.21", port: 21, at: t0)
        for port in 0 ..< 30 { tracker.observe(app: "a", ip: "203.0.113.21", port: UInt16(40_000 + port), at: t0.addingTimeInterval(1)) }
        #expect(tracker.evaluate(app: "a", policy: policy(.off, scans: true), now: t0.addingTimeInterval(2)).isEmpty)
        for port in 1 ... 20 { tracker.observe(app: "a", ip: "203.0.113.22", port: UInt16(port), at: t0.addingTimeInterval(1)) }
        #expect(tracker.evaluate(app: "a", policy: policy(.off, scans: true), now: t0.addingTimeInterval(2)).map(\.subject) == ["203.0.113.22"])
    }

    @Test("Touching the FTP port first does not hide a wide scan, nor does a control session outside the window")
    func ftpDoesNotHideScans() {
        var wide = ConnectionRateTracker()
        wide.observe(app: "a", ip: "203.0.113.30", port: 21, at: t0)
        for port in 0 ..< ConnectionRateTracker.ftpDataPorts + 1 { wide.observe(app: "a", ip: "203.0.113.30", port: UInt16(2_000 + port), at: t0) }
        #expect(wide.evaluate(app: "a", policy: policy(.off, scans: true), now: t0.addingTimeInterval(1)).map(\.kind) == [.portScan])
        var late = ConnectionRateTracker()
        late.observe(app: "a", ip: "203.0.113.31", port: 21, at: t0)
        let later = t0.addingTimeInterval(ConnectionRateTracker.scanWindow + 5)
        for port in 0 ..< 30 { late.observe(app: "a", ip: "203.0.113.31", port: UInt16(40_000 + port), at: later) }
        #expect(late.evaluate(app: "a", policy: policy(.off, scans: true), now: later).map(\.kind) == [.portScan])
    }

    @Test("One port on many hosts of a subnet is a sweep, other subnets are apart, web ports need more")
    func hostSweep() {
        var tracker = ConnectionRateTracker()
        for i in 1 ... 24 { tracker.observe(app: "a", ip: "10.0.5.\(i)", port: 445, at: t0) }
        for i in 1 ... 23 { tracker.observe(app: "a", ip: "10.0.6.\(i)", port: 445, at: t0) }
        let found = tracker.evaluate(app: "a", policy: policy(.off, scans: true), now: t0)
        #expect(found.map(\.kind) == [.hostSweep] && found.first?.subject == "10.0.5.0/24" && found.first?.port == 445)
        for i in 1 ... 50 { tracker.observe(app: "b", ip: "172.217.5.\(i)", port: 443, at: t0) }
        #expect(tracker.evaluate(app: "b", policy: policy(.off, scans: true), now: t0).isEmpty, "a browser reaching one content network")
        for i in 51 ... 72 { tracker.observe(app: "b", ip: "172.217.5.\(i)", port: 443, at: t0) }
        #expect(tracker.evaluate(app: "b", policy: policy(.off, scans: true), now: t0).count == 1)
    }

    @Test("Scan detection is off unless asked for, and the scan window is short")
    func scanOffAndWindow() {
        var tracker = ConnectionRateTracker()
        for i in 1 ... 30 { tracker.observe(app: "a", ip: "10.0.5.\(i)", port: 445, at: t0) }
        #expect(tracker.evaluate(app: "a", policy: policy(.warn, max: 10_000, scans: false), now: t0).isEmpty)
        #expect(tracker.evaluate(app: "a", policy: policy(.off, scans: true), now: t0.addingTimeInterval(40)).isEmpty)
    }

    @Test("Subnets and counted addresses")
    func addresses() {
        #expect(ConnectionRateTracker.subnet(of: "192.168.1.77") == "192.168.1.0/24")
        #expect(ConnectionRateTracker.subnet(of: "2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64")
        #expect(ConnectionRateTracker.subnet(of: "127.0.0.1") == nil && ConnectionRateTracker.subnet(of: "nonsense") == nil)
        #expect(!ConnectionRateTracker.counts(ip: "127.0.0.1") && !ConnectionRateTracker.counts(ip: "224.0.0.251"))
        #expect(!ConnectionRateTracker.counts(ip: "0.0.0.0") && !ConnectionRateTracker.counts(ip: "") && ConnectionRateTracker.counts(ip: "10.0.0.2"))
    }

    @Test("Memory is bounded: programs and events per program are capped")
    func bounded() {
        var tracker = ConnectionRateTracker()
        for i in 0 ..< (ConnectionRateTracker.maxApps + 40) {
            tracker.observe(app: "app\(i)", ip: "203.0.113.1", port: 443, at: t0.addingTimeInterval(Double(i)))
        }
        #expect(tracker.trackedApps == ConnectionRateTracker.maxApps)
        var one = ConnectionRateTracker()
        for i in 0 ..< (ConnectionRateTracker.maxEventsPerApp + 500) { one.observe(app: "a", ip: "203.0.113.\(i % 200)", port: 443, at: t0) }
        let found = one.evaluate(app: "a", policy: policy(max: 10_000), now: t0)
        #expect(found.isEmpty, "a flood over the cap reads as the cap, which stays under a limit of 10000")
        one.forget(app: "a")
        #expect(one.trackedApps == 0)
    }
}
