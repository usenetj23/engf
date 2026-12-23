import Foundation
import ENGFCore

extension AppModel {
    func recordFindings(_ alerts: [SecurityAlert], now: Date) {
        recordedFindings = recordedFindings.filter { $0.value <= now && now.timeIntervalSince($0.value) < 86_400 }
        let fresh = alerts.filter { recordedFindings[$0.id] == nil }
        let again = findingsToResend.isEmpty ? [] : alerts.filter { recordedFindings[$0.id] != nil && findingsToResend.contains($0.id) }
        guard !fresh.isEmpty || !again.isEmpty else { return }
        for alert in fresh {
            recordedFindings[alert.id] = now
            auditLog?.append("finding", "\(alert.severity.rawValue) \(alert.id)", at: now)
        }
        if !fresh.isEmpty { saveFindings(recordedFindings, StoreKey.recordedFindings) }
        guard let target = syslogTarget else { return }
        let sending = fresh + again, ids = Set(sending.map(\.id))
        findingsToResend.subtract(ids)
        if target.transport.isConnection { setUnsentFindings(unsentFindings.union(ids)) }
        let host = ProcessInfo.processInfo.hostName
        observeSyslog()
        sendSyslog(target, sending.map { settings.syslogFormat.message($0, host: host) })
    }

    private func setUnsentFindings(_ ids: Set<String>) {
        guard ids != unsentFindings else { return }
        unsentFindings = ids
        saveFindings(ids, StoreKey.unsentFindings)
    }

    private func saveFindings(_ value: some Encodable, _ key: String) {
        if let json = try? JSONEncoder().encode(value) { persist(.setting(key, String(decoding: json, as: UTF8.self))) }
    }

    func syslogChanged(_ status: SyslogStatus) {
        syslogStatus = status
        if status.state == .connected, status.queued == 0 { setUnsentFindings(findingsToResend) }
    }

    var syslogTarget: SyslogTarget? {
        SyslogTarget(settings.syslogTarget, transport: settings.syslogTransport, pin: settings.syslogPinnedSHA256)
    }

    func syncSyslog() {
        observeSyslog()
        if let target = syslogTarget { SyslogForwarder.shared.configure(target) } else {
            SyslogForwarder.shared.stop()
            findingsToResend = []
            setUnsentFindings([])
        }
        syncAuditForwarding()
    }

    static let auditForwardingBacklog = 100

    func syncAuditForwarding() {
        guard let auditLog else { return }
        guard settings.syslogAuditRecords, let target = syslogTarget else { auditLog.forward(backlog: 0, to: nil); return }
        let format = settings.syslogFormat, host = ProcessInfo.processInfo.hostName, send = sendSyslog
        auditLog.forward(backlog: Self.auditForwardingBacklog) { records in
            send(target, records.map { format.message($0, host: host) })
        }
    }

    func observeSyslog() {
        SyslogForwarder.shared.onChange { [weak self] status in
            Task { @MainActor in self?.syslogChanged(status) }
        }
    }

    func auditRules() {
        guard let auditLog, isLoaded else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        struct Enforced: Encodable { let action: RuleAction; let condition: RuleCondition; let lifetime: RuleLifetime; let enabled: Bool }
        let current = Dictionary(rules.map { rule in
            let enforced = Enforced(action: rule.action, condition: rule.condition, lifetime: rule.lifetime, enabled: rule.isEnabled)
            return (rule.id, String(decoding: (try? encoder.encode(enforced)) ?? Data(), as: UTF8.self))
        }, uniquingKeysWith: { first, _ in first })
        defer { auditedRules = current }
        guard let before = auditedRules else { return }
        for (id, detail) in current where before[id] != detail {
            auditLog.append(before[id] == nil ? "rule added" : "rule changed", "\(id.uuidString) \(detail)")
        }
        for (id, detail) in before where current[id] == nil { auditLog.append("rule removed", "\(id.uuidString) \(detail)") }
        if current != before { noteConfigurationChange(.rules) }
    }
}
