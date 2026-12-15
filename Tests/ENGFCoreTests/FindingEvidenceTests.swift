import CryptoKit
import Foundation
import Testing
@testable import ENGFCore

@Suite("Evidence on a finding")
struct FindingEvidenceTests {
    private func sample(id: String = "c1", at: Date = Date(), sent: Int = 10, received: Int = 10) -> FindingEvidence {
        FindingEvidence(id: id, findingID: "idsMatch|203.0.113.9", at: at, process: "curl", host: "203.0.113.9",
                        remoteIP: "203.0.113.9", remotePort: 80, transport: "tcp", rules: ["Test rule (sid 1000900)"],
                        outbound: Data(repeating: 0x41, count: sent), inbound: Data(repeating: 0x42, count: received))
    }

    @Test("A sealed record opens with its key and not with another or none")
    func encryptionRoundTrip() throws {
        let key = SymmetricKey(size: .bits256)
        let sealed = try #require(EvidenceVault.seal(sample(), with: key))
        #expect(sealed.starts(with: AtRestVault.marker))
        #expect(sealed.range(of: Data(repeating: 0x41, count: 10)) == nil)
        let opened = try #require(EvidenceVault.open(sealed, with: key))
        #expect(opened.process == "curl" && opened.outbound == Data(repeating: 0x41, count: 10))
        #expect(EvidenceVault.open(sealed, with: SymmetricKey(size: .bits256)) == nil)
        #expect(EvidenceVault.open(sealed, with: nil) == nil)
        var changed = sealed
        changed[changed.count - 1] ^= 0xFF
        #expect(EvidenceVault.open(changed, with: key) == nil)
    }

    @Test("A plain record is never accepted as evidence")
    func plainRejected() throws {
        let plain = try JSONEncoder().encode(sample())
        #expect(EvidenceVault.open(plain, with: SymmetricKey(size: .bits256)) == nil)
    }

    @Test("At most 2 KB are kept for each direction")
    func bound() {
        let big = sample(sent: 10_000, received: 5_000)
        #expect(big.outbound.count == 2048 && big.inbound.count == 2048)
        let report = InspectionReport(connectionID: "x", host: "h", port: 80, evidenceSent: Data(count: 9000))
        #expect(report.evidenceSent?.count == 2048)
    }

    @Test("Retention removes old records and the cap removes the oldest")
    func retentionAndCap() {
        let now = Date()
        func entry(_ id: String, daysAgo: Double, size: Int) -> EvidencePolicy.Entry {
            EvidencePolicy.Entry(id: id, at: now.addingTimeInterval(-daysAgo * 86_400), size: size)
        }
        let entries = [entry("old", daysAgo: 8, size: 10), entry("a", daysAgo: 3, size: 60), entry("b", daysAgo: 2, size: 60), entry("c", daysAgo: 1, size: 60)]
        #expect(EvidencePolicy.expired(entries, now: now, days: 7, maximumBytes: 1000) == ["old"])
        #expect(Set(EvidencePolicy.expired(entries, now: now, days: 7, maximumBytes: 100)) == ["old", "a", "b"])
        #expect(EvidencePolicy.expired(entries, now: now, days: 1, maximumBytes: 1000).count == 3)
        #expect(EvidencePolicy.clampedDays(0) == 1 && EvidencePolicy.clampedDays(99) == 30)
    }

    @Test("The store keeps sealed records per finding and prunes them")
    func store() async throws {
        let store = try Store(location: .memory)
        let key = SymmetricKey(size: .bits256)
        let now = Date()
        let fresh = sample(id: "fresh", at: now), stale = sample(id: "stale", at: now.addingTimeInterval(-9 * 86_400))
        for item in [stale, fresh] {
            try await store.save(evidence: try #require(EvidenceVault.seal(item, with: key)), id: item.id, findingID: item.findingID,
                                 at: item.at, now: now, retentionDays: 7)
        }
        let kept = try await store.sealedEvidence(findingID: fresh.findingID)
        #expect(kept.count == 1 && EvidenceVault.open(kept[0], with: key)?.id == "fresh")
        #expect(try await store.evidenceFindingIDs() == [fresh.findingID])
        try await store.pruneEvidence(now: now, retentionDays: 7, maximumBytes: 1)
        #expect(try await store.evidenceEntries().isEmpty)
    }

    @Test("Setting off keeps nothing; on, a critical match reports the first bytes of both directions")
    func flowKeepsOnlyCriticalWhenAsked() {
        let rule = "alert tcp any any -> any 80 (msg:\"Test\"; content:\"SECRET\"; priority:1; sid:1000900;)"
        let endpoints = FlowInspection.Endpoints(localIP: "192.168.1.20", localPort: 50_000, remoteIP: "203.0.113.9", remotePort: 80,
                                                 datagram: false, servicePort: 80)
        let request = Array("GET /SECRET HTTP/1.1\r\nHost: a\r\n\r\n".utf8)
        let response = Array("HTTP/1.1 200 OK\r\n\r\n".utf8)
        for keeps in [false, true] {
            let engine = InspectionEngine(InspectionSettings(identifies: true, detects: true, rules: [rule], keepsEvidence: keeps))
            var flow = FlowInspection(endpoints)
            _ = flow.consume(request, at: 0, outbound: true, engine: engine)
            _ = flow.consume(response, at: 0, outbound: false, engine: engine)
            let report = flow.report(connectionID: "c", host: "203.0.113.9")
            #expect(report.hits.first?.severity == .critical)
            #expect((report.evidenceSent == Data(request)) == keeps)
            #expect((report.evidenceReceived == Data(response)) == keeps)
        }
    }

    @Test("A match below critical keeps no evidence")
    func warningKeepsNothing() {
        let rule = "alert tcp any any -> any 80 (msg:\"Test\"; content:\"SECRET\"; priority:2; sid:1000901;)"
        let endpoints = FlowInspection.Endpoints(localIP: "192.168.1.20", localPort: 50_000, remoteIP: "203.0.113.9", remotePort: 80,
                                                 datagram: false, servicePort: 80)
        let engine = InspectionEngine(InspectionSettings(identifies: true, detects: true, rules: [rule], keepsEvidence: true))
        var flow = FlowInspection(endpoints)
        _ = flow.consume(Array("GET /SECRET HTTP/1.1\r\n\r\n".utf8), at: 0, outbound: true, engine: engine)
        let report = flow.report(connectionID: "c", host: "h")
        #expect(!report.hits.isEmpty && report.evidenceSent == nil)
    }

    @Test("Evidence needs detection in force, and the settings default to off")
    func defaults() throws {
        #expect(!AppSettings().keepsEvidence && AppSettings().evidenceRetentionDays == 7)
        #expect(!InspectionSettings(identifies: true, detects: false, keepsEvidence: true).keepsEvidenceInForce)
        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data("{\"evidenceRetentionDays\":99}".utf8))
        #expect(decoded.evidenceRetentionDays == 30)
        let hexed = FindingEvidence.hexDump(Data("AB\u{01}".utf8))
        #expect(hexed.hasPrefix("0000  41 42 01") && hexed.hasSuffix("AB."))
    }
}
