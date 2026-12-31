import Foundation
import ENGFCore

extension AppModel {
    static let mcpCheckInterval: TimeInterval = 300

    func pollMCPServers(now: Date) {
        guard let load = mcpConfigLoader, !mcpChecking, Due.isDue(mcpCheckedAt, every: Self.mcpCheckInterval, now: now) else { return }
        mcpChecking = true
        mcpCheckedAt = now
        let previous = mcpFingerprints
        Task { @MainActor [weak self] in
            let (current, problems) = await Self.fingerprintMCP(load, previous: previous)
            guard let self else { return }
            self.mcpChecking = false
            self.applyMCP(current, problems: problems, now: now)
        }
    }

    @concurrent private static func fingerprintMCP(_ load: @Sendable () -> MCPReading, previous: [String: MCPFingerprint]?) async -> ([MCPFingerprint], [MCPSettingsProblem]) {
        let reading = load()
        return (MCPWatch.fingerprints(of: reading.servers, previous: previous), reading.problems)
    }

    func applyMCP(_ current: [MCPFingerprint], problems: [MCPSettingsProblem] = [], now: Date) {
        let outcome = MCPWatch.compare(previous: mcpFingerprints, current: current, problems: problems, unread: mcpUnread)
        if outcome.needsCleanup || !outcome.exposed.isEmpty {
            mcpCleanup = Set((mcpCleanup ?? []) + outcome.exposed.map { Self.auditName($0.server) }).sorted()
            mcpCleanupTriedAt = .distantPast
        }
        if outcome.stored != mcpFingerprints, let json = try? JSONEncoder().encode(outcome.stored) {
            mcpFingerprints = outcome.stored
            let cleanup = mcpCleanup.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
            persist(.mcpFingerprints(String(decoding: json, as: UTF8.self), cleanup: cleanup))
        }
        if outcome.unread != mcpUnread {
            mcpUnread = outcome.unread
            saveFindings(outcome.unread, StoreKey.mcpUnread)
        }
        tellExposed(outcome.exposed, now: now)
        cleanUpMCP(now: now)
        let alerts = outcome.changes.map { MCPWatch.alert(for: $0, at: now) }
        guard !alerts.isEmpty else { return }
        for alert in alerts { raiseSticky(alert, keepFirstDate: false) }
        for change in outcome.changes {
            auditLog?.append("mcp server \(change.kind.rawValue)", "\(Self.auditName(change.server)). " + change.details.joined(separator: "; "), at: now)
        }
        if isDetectionEnabled(.mcpServer) { notifyThreats(alerts, anySeverity: true) }
        refreshSecurityIntelligence(now: now)
    }

    private static func auditName(_ server: MCPFingerprint) -> String { "\(server.client): \(server.shownName)" }

    private func tellExposed(_ exposed: [MCPWatch.Exposure], now: Date) {
        guard !exposed.isEmpty else { return }
        let alerts = exposed.map { MCPWatch.exposureAlert(for: $0, at: now) }
        for alert in alerts {
            for (id, old) in stickyAlerts where old.kind == alert.kind && old.entity == alert.entity { stickyAlerts[id] = nil }
            raiseSticky(alert, keepFirstDate: false)
        }
        auditLog?.append("mcp keys masked", exposed.map { Self.auditName($0.server) }.joined(separator: "; "), at: now)
        notifyThreats(alerts, anySeverity: true)
        refreshSecurityIntelligence(now: now)
    }

    static let cleanupInterval: TimeInterval = 3600

    func cleanUpMCP(now: Date) {
        guard mcpCleanup != nil, Due.isDue(mcpCleanupTriedAt, every: Self.cleanupInterval, now: now) else { return }
        mcpCleanupTriedAt = now
        persist(.cleanUp(due: StoreKey.mcpCleanup) { [weak self] result in
            Task { @MainActor in self?.mcpCleanedUp(result, triedAt: now) }
        })
    }

    func mcpCleanedUp(_ result: Store.CleanUp, triedAt: Date) {
        if result == .noRoom, !mcpCleanupLacksRoom {
            mcpCleanupLacksRoom = true
            auditLog?.append("mcp keys not yet removed from the database", "no room on the disk", at: clock())
        }
        guard result == .done, triedAt == mcpCleanupTriedAt, let servers = mcpCleanup else { return }
        mcpCleanup = nil
        mcpCleanupLacksRoom = false
        if !servers.isEmpty { auditLog?.append("mcp keys removed from the database", servers.joined(separator: "; "), at: clock()) }
        persist(.setting(StoreKey.mcpCleanup, ""))
    }
}
