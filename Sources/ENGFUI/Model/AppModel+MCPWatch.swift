import Foundation
import ENGFCore

extension AppModel {
    static let mcpCheckInterval: TimeInterval = 300

    func pollMCPServers(now: Date) {
        guard let load = mcpConfigLoader, !mcpChecking, now.timeIntervalSince(mcpCheckedAt) >= Self.mcpCheckInterval else { return }
        mcpChecking = true
        mcpCheckedAt = now
        let previous = mcpFingerprints
        Task { @MainActor [weak self] in
            let current = await Self.fingerprintMCP(load, previous: previous)
            guard let self else { return }
            self.mcpChecking = false
            self.applyMCP(current, now: now)
        }
    }

    @concurrent private static func fingerprintMCP(_ load: @Sendable () -> [MCPServer], previous: [String: MCPFingerprint]?) async -> [MCPFingerprint] {
        MCPWatch.fingerprints(of: load(), previous: previous)
    }

    func applyMCP(_ current: [MCPFingerprint], now: Date) {
        let outcome = MCPWatch.compare(previous: mcpFingerprints, current: current)
        guard outcome.stored != mcpFingerprints else { return }
        mcpFingerprints = outcome.stored
        if let json = try? JSONEncoder().encode(outcome.stored) {
            persist(.setting(StoreKey.mcpFingerprints, String(decoding: json, as: UTF8.self)))
        }
        let alerts = outcome.changes.map { MCPWatch.alert(for: $0, at: now) }
        guard !alerts.isEmpty else { return }
        for alert in alerts { raiseSticky(alert, keepFirstDate: false) }
        for change in outcome.changes {
            auditLog?.append("mcp server \(change.kind.rawValue)", "\(change.server.client): \(change.server.name). " + change.details.joined(separator: "; "), at: now)
        }
        if isDetectionEnabled(.mcpServer) { notifyThreats(alerts, anySeverity: true) }
        refreshSecurityIntelligence(now: now)
    }
}
