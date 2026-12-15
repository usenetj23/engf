import CryptoKit
import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

private struct FixedKey: VaultKeyProvider {
    let value: SymmetricKey
    func key() -> SymmetricKey? { value }
}

@MainActor @Suite("Late evidence for critical findings")
struct LateEvidenceModelTests {
    private let now = Date()

    private func model(reply: EvidenceReply?, asked: Asked = Asked()) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.settings.keepsEvidence = true
        m.settings.inspectionEnabled = true
        m.evidenceKeys = FixedKey(value: SymmetricKey(size: .bits256))
        m.evidenceFetcher = { ids in asked.add(ids); return reply }
        return m
    }

    final class Asked: @unchecked Sendable {
        private let lock = NSLock()
        private var all: [[String]] = []
        func add(_ ids: [String]) { lock.withLock { all.append(ids) } }
        var requests: [[String]] { lock.withLock { all } }
    }

    private var connection: Connection {
        Connection(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .unsigned)),
                   endpoint: Endpoint(host: "evil.example", ip: "203.0.113.9", port: 4444, transport: .tcp), firstSeen: now,
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private var finding: SecurityAlert {
        SecurityAlert(kind: .beacon, severity: .critical, message: "m", entity: "evil.example", appNames: ["curl"], occurredAt: now)
    }

    @Test("A late critical finding gets sealed evidence linked to its id")
    func linksEvidence() async throws {
        let c = connection
        let held = HeldFlowBytes(id: c.id, at: now, host: "evil.example", port: 4444, outbound: Data("GET /".utf8), inbound: Data("HTTP".utf8))
        let asked = Asked()
        let m = try model(reply: EvidenceReply(found: [held], missing: []), asked: asked)
        await m.keepLateEvidence(for: [finding], connections: [c], now: now)?.value
        await m.flushPersistence()
        #expect(asked.requests == [[c.id]])
        #expect(m.evidenceFindingIDs.contains(finding.id) && m.evidenceGaps.isEmpty)
        let records = await m.evidence(forFinding: finding.id)
        #expect(records.count == 1 && records[0].outbound == Data("GET /".utf8) && records[0].inbound == Data("HTTP".utf8))
        #expect(records[0].process == "curl" && records[0].remoteIP == "203.0.113.9" && records[0].findingID == finding.id)
    }

    @Test("A flow the filter no longer holds is noted, and nothing is asked twice")
    func missingIsNoted() async throws {
        let c = connection
        let asked = Asked()
        let m = try model(reply: EvidenceReply(found: [], missing: [c.id]), asked: asked)
        await m.keepLateEvidence(for: [finding], connections: [c], now: now)?.value
        #expect(m.evidenceGaps[finding.id]?.gap == .notHeld && !m.evidenceFindingIDs.contains(finding.id))
        #expect(asked.requests.count == 1)
    }

    @Test("An unanswered request is noted as the filter being silent")
    func silentFilter() async throws {
        let m = try model(reply: nil)
        await m.keepLateEvidence(for: [finding], connections: [connection], now: now)?.value
        #expect(m.evidenceGaps[finding.id]?.gap == .filterSilent)
    }

    @Test("Without a recent connection nothing is asked")
    func noFlow() throws {
        let asked = Asked()
        let m = try model(reply: nil, asked: asked)
        let task = m.keepLateEvidence(for: [finding], connections: [], now: now)
        #expect(task == nil && asked.requests.isEmpty && m.evidenceGaps[finding.id]?.gap == .noRecentFlow)
    }

    @Test("With the setting off nothing is asked or noted")
    func settingOff() throws {
        let asked = Asked()
        let m = try model(reply: nil, asked: asked)
        m.settings.keepsEvidence = false
        #expect(m.keepLateEvidence(for: [finding], connections: [connection], now: now) == nil)
        #expect(asked.requests.isEmpty && m.evidenceGaps.isEmpty)
    }

    @Test("A finding that already has evidence is not asked for again")
    func alreadyHasEvidence() throws {
        let asked = Asked()
        let m = try model(reply: nil, asked: asked)
        m.evidenceFindingIDs.insert(finding.id)
        #expect(m.keepLateEvidence(for: [finding], connections: [connection], now: now) == nil && asked.requests.isEmpty)
    }
}
