import Foundation
import ENGFCore

struct EvidenceGapRecord: Codable, Sendable, Hashable {
    var gap: EvidenceGap
    var at: Date
}

extension AppModel {
    static let maximumEvidenceGaps = 200

    @discardableResult
    func keepLateEvidence(for findings: [SecurityAlert], connections: [Connection], now: Date) -> Task<Void, Never>? {
        guard settings.keepsEvidence, settings.inspectionEnabled, let fetch = evidenceFetcher else { return nil }
        var asks: [(SecurityAlert, [String])] = []
        for finding in findings where !evidenceFindingIDs.contains(finding.id) {
            let ids = LateEvidence.candidateIDs(for: finding, connections: connections, now: now)
            if ids.isEmpty { noteGap(.noRecentFlow, for: finding.id, now: now) } else { asks.append((finding, ids)) }
        }
        guard !asks.isEmpty else { return nil }
        let byID = Dictionary(connections.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return Task { [weak self] in
            for (finding, ids) in asks {
                let reply = await fetch(ids)
                self?.applyLateEvidence(reply, for: finding, connections: byID, now: Date())
            }
        }
    }

    func applyLateEvidence(_ reply: EvidenceReply?, for finding: SecurityAlert, connections: [String: Connection], now: Date) {
        guard let reply else { noteGap(.filterSilent, for: finding.id, now: now); return }
        guard !reply.found.isEmpty else { noteGap(.notHeld, for: finding.id, now: now); return }
        guard evidenceKeys.key() != nil else { noteGap(.noKey, for: finding.id, now: now); return }
        for held in reply.found {
            let connection = connections[held.id]
            let evidence = FindingEvidence(id: "\(held.id)|late|\(finding.id)", findingID: finding.id, at: held.at,
                                           process: connection?.app.name ?? finding.appNames.first ?? "", host: held.host,
                                           remoteIP: connection?.endpoint.ip ?? "", remotePort: held.port,
                                           transport: connection?.endpoint.transport.rawValue ?? "", rules: [Localization.inEnglish { finding.kind.title }],
                                           outbound: held.outbound, inbound: held.inbound)
            persist(.evidence(evidence, retentionDays: settings.evidenceRetentionDays, keys: evidenceKeys))
        }
        evidenceFindingIDs.insert(finding.id)
        if evidenceGaps.removeValue(forKey: finding.id) != nil { saveEvidenceGaps() }
    }

    private func noteGap(_ gap: EvidenceGap, for findingID: String, now: Date) {
        evidenceGaps[findingID] = EvidenceGapRecord(gap: gap, at: now)
        let cutoff = now.addingTimeInterval(-Double(EvidencePolicy.clampedDays(settings.evidenceRetentionDays)) * 86_400)
        evidenceGaps = evidenceGaps.filter { $0.value.at >= cutoff }
        if evidenceGaps.count > Self.maximumEvidenceGaps {
            let keep = evidenceGaps.sorted { $0.value.at > $1.value.at }.prefix(Self.maximumEvidenceGaps)
            evidenceGaps = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
        }
        saveEvidenceGaps()
    }

    private func saveEvidenceGaps() {
        guard let json = try? JSONEncoder().encode(evidenceGaps) else { return }
        persist(.setting(StoreKey.evidenceGaps, String(decoding: json, as: UTF8.self)))
    }
}
