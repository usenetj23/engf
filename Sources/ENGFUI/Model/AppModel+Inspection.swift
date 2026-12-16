import Foundation
import ENGFCore

extension AppModel {
    func noteInspection(_ report: InspectionReport) {
        let id = storedID(report.connectionID)
        var connection = flows[id]
        if var c = connection {
            if let found = report.identified { c.identifiedProtocol = found }
            if let dropped = report.dropped {
                c.state = .blocked
                c.isLive = false
                c.verdict = Verdict(action: .deny, source: .intrusionPrevention(sid: dropped.sid),
                                    reason: InspectionReport.dropReason(dropped))
                if !isHidden(c.app) { pendingLog.append(LogEntry(c)) }
            }
            if report.droppedForMismatch == true, let why = report.mismatch {
                c.state = .blocked
                c.isLive = false
                c.verdict = Verdict(action: .deny, source: .protocolMismatch, reason: InspectionReport.mismatchDropReason(why))
                if !isHidden(c.app) { pendingLog.append(LogEntry(c)) }
            }
            if report.droppedForWeakTls == true, let what = report.weakTls {
                c.state = .blocked
                c.isLive = false
                c.verdict = Verdict(action: .deny, source: .weakTls, reason: InspectionReport.weakTlsDropReason(what))
                if !isHidden(c.app) { pendingLog.append(LogEntry(c)) }
            }
            if let object = report.droppedByPattern {
                c.state = .blocked
                c.isLive = false
                c.verdict = Verdict(action: .deny, source: .bytePattern, reason: InspectionReport.patternDropReason(object))
                if !isHidden(c.app) { pendingLog.append(LogEntry(c)) }
            }
            if c != flows[id] {
                flows[id] = c
                flowChanged(id, listedAt: c.lastSeen)
            }
            connection = c
        }
        raiseInspectionFindings(report, appName: connection?.app.name, isAppleSystem: connection?.app.signing.kind == .appleSystem)
        keepEvidence(report, connection: connection)
        if let posture = report.tls, settings.recordsTlsPosture, let app = connection?.app {
            noteTlsPosture(posture, app: app.id, report.connectionID, at: report.at)
        }
    }

    private func noteTlsPosture(_ posture: TlsPosture, app: String, _ connectionID: String, at: Date) {
        guard tlsPostureCounted.insert(connectionID).inserted else { return }
        if tlsPostureCounted.count > 4096 { tlsPostureCounted = [connectionID] }
        tlsPosture.record(app: app, posture, at: at)
    }

    private func keepEvidence(_ report: InspectionReport, connection: Connection?) {
        guard settings.keepsEvidence, settings.intrusionDetection, let connection,
              report.evidenceSent != nil || report.evidenceReceived != nil else { return }
        let critical = report.hits.filter { $0.severity == .critical }
        guard !critical.isEmpty else { return }
        let evidence = FindingEvidence(id: report.connectionID, findingID: "\(SecurityAlertKind.idsMatch.rawValue)|\(report.host)",
                                       at: report.at, process: connection.app.name, host: report.host,
                                       remoteIP: connection.endpoint.ip, remotePort: report.port,
                                       transport: connection.endpoint.transport.rawValue, rules: critical.map(\.title),
                                       outbound: report.evidenceSent ?? Data(), inbound: report.evidenceReceived ?? Data())
        persist(.evidence(evidence, retentionDays: settings.evidenceRetentionDays, keys: evidenceKeys))
        evidenceFindingIDs.insert(evidence.findingID)
    }

    func evidence(forFinding id: String) async -> [FindingEvidence] {
        guard let key = evidenceKeys.key(), let sealed = try? await store.sealedEvidence(findingID: id) else { return [] }
        return sealed.compactMap { EvidenceVault.open($0, with: key) }
    }

    func deleteAllEvidence() {
        evidenceFindingIDs = []
        evidenceGaps = [:]
        persist(.setting(StoreKey.evidenceGaps, "{}"))
        persist(.clearEvidence)
    }

    private func raiseInspectionFindings(_ report: InspectionReport, appName: String?, isAppleSystem: Bool) {
        let ignoredKinds = Set(settings.alertsIgnoredKinds.compactMap(SecurityAlertKind.init(rawValue:)))
        guard !settings.alertsIgnoredHosts.contains(report.host) else { return }
        let who = appName ?? "A program"
        let apps = appName.map { [$0] } ?? []
        var raised = false
        let unrecognised = report.identified?.kind ?? .unknown == .unknown
        if let reason = report.mismatch, !(isAppleSystem && unrecognised), !ignoredKinds.contains(.protocolMismatch) {
            let found = report.identified?.title ?? "Unknown data"
            raiseSticky(SecurityAlert(kind: .protocolMismatch, severity: .warning,
                                      message: "\(who) connected to \(report.host) on port \(report.port): \(reason) (found \(found))",
                                      entity: report.host, appNames: apps, occurredAt: report.at), keepFirstDate: false)
            raised = true
        }
        if let what = report.weakTls, !ignoredKinds.contains(.weakTls) {
            let ended = report.droppedForWeakTls == true ? ". The connection was ended" : ""
            raiseSticky(SecurityAlert(kind: .weakTls, severity: .warning,
                                      message: "\(who) connected to \(report.host) on port \(report.port): the server negotiated \(what)\(ended)",
                                      entity: report.host, appNames: apps, occurredAt: report.at), keepFirstDate: false)
            raised = true
        }
        if !report.hits.isEmpty, !ignoredKinds.contains(.idsMatch) {
            let worst = report.hits.map(\.severity).max() ?? .info
            let rules = report.hits.map(\.title).joined(separator: "; ")
            let dropped = report.dropped.map { ". Dropped by \($0.title)" } ?? ""
            raiseSticky(SecurityAlert(kind: .idsMatch, severity: worst,
                                      message: "\(who) to \(report.host) on port \(report.port) matched \(rules)\(dropped)",
                                      entity: report.host, appNames: apps, occurredAt: report.at), keepFirstDate: false)
            raised = true
        }
        if raised { refreshSecurityIntelligence(now: report.at) }
    }

    func isExemptFromPrevention(_ app: AppIdentity) -> Bool {
        settings.inspectionExemptApps.contains { $0.matches(app) }
    }

    func setExemptFromPrevention(_ exempt: Bool, for app: AppIdentity) {
        updateSettings(by: .window) { s in
            if exempt {
                let ref = app.ref()
                if !s.inspectionExemptApps.contains(ref) { s.inspectionExemptApps.append(ref) }
            } else {
                s.inspectionExemptApps.removeAll { $0.matches(app) }
            }
        }
    }

    var inspectionSettings: InspectionSettings {
        let s = settings
        guard s.inspectionEnabled else { return InspectionSettings() }
        let usesImported = s.inspectionUsesImportedRules && s.intrusionDetection
        let key = InspectionCacheKey(detects: s.intrusionDetection, prevents: s.intrusionPrevention,
                                     blocksMismatch: s.inspectionBlocksMismatch, blocksWeakTls: s.inspectionBlocksWeakTls,
                                     keepsEvidence: s.keepsEvidence, readsTlsPosture: s.recordsTlsPosture, catalog: s.inspectionCatalogRules, drop: s.inspectionDropRules, exempt: s.inspectionExemptApps,
                                     importedRevision: usesImported ? captures.rulesRevision : nil)
        if let cached = inspectionCache, cached.key == key { return cached.value }
        let ready = PacketRuleCatalog.all.filter { s.inspectionCatalogRules.contains($0.sid) }.map(\.line)
        let imported = usesImported ? captures.liveRules.map(\.line) : []
        let built = InspectionSettings(identifies: true, detects: s.intrusionDetection, prevents: s.intrusionPrevention,
                                       rules: ready + imported, dropSIDs: s.inspectionDropRules,
                                       blocksMismatch: s.inspectionBlocksMismatch, keepsEvidence: s.keepsEvidence, readsTlsPosture: s.recordsTlsPosture,
                                       exemptApps: s.inspectionExemptApps, blocksWeakTls: s.inspectionBlocksWeakTls)
        inspectionCache = (key, built)
        return built
    }
}

struct InspectionCacheKey: Hashable {
    var detects: Bool
    var prevents: Bool
    var blocksMismatch: Bool
    var blocksWeakTls: Bool
    var keepsEvidence: Bool
    var readsTlsPosture: Bool
    var catalog: Set<Int>
    var drop: Set<Int>
    var exempt: [AppRef]
    var importedRevision: Int?
}
