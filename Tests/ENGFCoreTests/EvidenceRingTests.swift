import Foundation
import Testing
@testable import ENGFCore

@Suite("Late evidence ring")
struct EvidenceRingTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func ring(_ flows: Int = 512, age: TimeInterval = 120, bytes: Int = 2 * 1024 * 1024) -> EvidenceRing {
        let r = EvidenceRing(maximumFlows: flows, maximumAge: age, maximumTotalBytes: bytes)
        r.setEnabled(true)
        return r
    }

    private func put(_ r: EvidenceRing, _ id: String, at: Date, out: Int = 10, in inbound: Int = 0) {
        r.record(id: id, host: "h", port: 80, outbound: true, offset: 0, bytes: [UInt8](repeating: 0x41, count: out), at: at)
        if inbound > 0 { r.record(id: id, host: "h", port: 80, outbound: false, offset: 0, bytes: [UInt8](repeating: 0x42, count: inbound), at: at) }
    }

    @Test("Nothing is kept while the setting is off, and turning it off empties the ring")
    func offKeepsNothing() {
        let r = EvidenceRing()
        put(r, "a", at: t0)
        #expect(r.count == 0)
        r.setEnabled(true)
        put(r, "a", at: t0)
        #expect(r.count == 1)
        r.setEnabled(false)
        #expect(r.count == 0 && r.byteCount == 0)
    }

    @Test("At most 512 flows; the oldest go first")
    func countBound() {
        let r = ring()
        for i in 0 ..< 600 { put(r, "f\(i)", at: t0.addingTimeInterval(Double(i) * 0.1)) }
        #expect(r.count == 512)
        let reply = r.take(ids: ["f0", "f87", "f88", "f599"], at: t0.addingTimeInterval(61))
        #expect(reply.missing == ["f0", "f87"] && reply.found.map(\.id) == ["f88", "f599"])
    }

    @Test("A flow older than the age is gone")
    func ageBound() {
        let r = ring(age: 120)
        put(r, "old", at: t0)
        put(r, "new", at: t0.addingTimeInterval(100))
        let reply = r.take(ids: ["old", "new"], at: t0.addingTimeInterval(130))
        #expect(reply.missing == ["old"] && reply.found.map(\.id) == ["new"])
        #expect(EvidenceRing(maximumAge: 9999).take(ids: [], at: t0).found.isEmpty)
    }

    @Test("The total bytes are capped and a larger cap than the maximum is ignored")
    func byteBound() {
        let r = ring(bytes: 10_000)
        for i in 0 ..< 10 { put(r, "f\(i)", at: t0.addingTimeInterval(Double(i)), out: 2048, in: 1024) }
        #expect(r.byteCount <= 10_000 && r.count == 3)
        let big = EvidenceRing(maximumTotalBytes: 100 * 1024 * 1024)
        big.setEnabled(true)
        for i in 0 ..< 512 { put(big, "f\(i)", at: t0, out: 2048, in: 2048) }
        #expect(big.byteCount <= EvidenceRing.maximumTotalBytes)
    }

    @Test("Each direction holds at most 2 KB, and a peek that shows the start again replaces it")
    func perFlowBound() throws {
        let r = ring()
        r.record(id: "a", host: "h", port: 1, outbound: true, offset: 0, bytes: [UInt8](repeating: 1, count: 100), at: t0)
        r.record(id: "a", host: "h", port: 1, outbound: true, offset: 0, bytes: [UInt8](repeating: 2, count: 5000), at: t0)
        r.record(id: "a", host: "h", port: 1, outbound: true, offset: 4000, bytes: [1], at: t0)
        let held = try #require(r.take(ids: ["a"], at: t0).found.first)
        #expect(held.outbound.count == 2048 && held.outbound.allSatisfy { $0 == 2 } && held.inbound.isEmpty)
    }

    @Test("Taking drops the flow from the ring and unknown ids are missing")
    func takeDrops() {
        let r = ring()
        put(r, "a", at: t0, out: 4, in: 6)
        let first = r.take(ids: ["a", "zzz"], at: t0)
        #expect(first.found.first?.outbound.count == 4 && first.found.first?.inbound.count == 6 && first.missing == ["zzz"])
        #expect(r.take(ids: ["a"], at: t0).missing == ["a"] && r.count == 0 && r.byteCount == 0)
    }

    @Test("A request needs 1 to 64 sane flow ids")
    func requestValidation() throws {
        func data(_ ids: [String]) -> Data { FilterIPC.encode(EvidenceRequest(ids: ids))! }
        #expect(EvidenceRequest.validated(data(["a|h|80|tcp|outgoing"])) == ["a|h|80|tcp|outgoing"])
        #expect(EvidenceRequest.validated(data(["a", "a", "b"])) == ["a", "b"])
        #expect(EvidenceRequest.validated(data((0 ..< 64).map(String.init))) != nil)
        #expect(EvidenceRequest.validated(data((0 ..< 65).map(String.init))) == nil)
        #expect(EvidenceRequest.validated(data([])) == nil)
        #expect(EvidenceRequest.validated(data([""])) == nil)
        #expect(EvidenceRequest.validated(data(["x\u{0}y"])) == nil)
        #expect(EvidenceRequest.validated(data([String(repeating: "a", count: 513)])) == nil)
        #expect(EvidenceRequest.validated(Data("not json".utf8)) == nil)
        #expect(EvidenceRequest.validated(Data(repeating: 0x20, count: 200_000)) == nil)
    }

    @Test("Candidates are recent, belong to the finding's program and remote, and are not denied")
    func candidates() {
        func conn(_ app: String, _ host: String, ago: TimeInterval, deny: Bool = false) -> Connection {
            Connection(app: AppIdentity(name: app, path: "/Applications/\(app).app", signing: CodeSigning(kind: .unsigned)),
                       endpoint: Endpoint(host: host, ip: "203.0.113.9", port: 443, transport: .tcp), firstSeen: t0.addingTimeInterval(-ago),
                       verdict: Verdict(action: deny ? .deny : .allow, source: .modeDefault(.silentAllow), reason: "t"))
        }
        let alert = SecurityAlert(kind: .beacon, severity: .critical, message: "m", entity: "evil.example", appNames: ["curl"], occurredAt: t0)
        let all = [conn("curl", "evil.example", ago: 10), conn("curl", "evil.example", ago: 500), conn("curl", "other.example", ago: 10),
                   conn("wget", "evil.example", ago: 10), conn("curl", "evil.example", ago: 20, deny: true)]
        #expect(LateEvidence.candidateIDs(for: alert, connections: all, now: t0) == [all[0].id])
    }
}
