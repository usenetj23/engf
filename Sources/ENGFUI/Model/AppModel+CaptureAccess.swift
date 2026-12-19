import Foundation
import ENGFCore

extension AppModel {
    static let captureAccessEventLimit = 50

    func captureAccessConfig(ownTeamID: String?) -> CaptureAccessConfig {
        CaptureAccessConfig(mode: settings.captureAccessMode, rules: settings.captureAccessRules,
                            ownTeamID: ownTeamID, ownBundleID: FilterIPC.appBundleID)
    }

    func syncCaptureAccess() {
        if settings.captureAccessMode == .off {
            captureAccessEvents = []
            captureAccessDroppedEvents = 0
        }
        guard let onCaptureAccessChanged else { return }
        onCaptureAccessChanged(settings.captureAccessMode == .off ? nil : captureAccessConfig(ownTeamID: nil))
    }

    func sendCaptureAccessCommand(_ command: CaptureAccessCommand) {
        onCaptureAccessCommand?(command)
    }

    public func setCaptureAccessDropped(_ count: Int) {
        guard count != captureAccessDroppedEvents else { return }
        if count > captureAccessDroppedEvents {
            auditLog?.append("packet capture", "The extension dropped \(count - captureAccessDroppedEvents) notices it could not deliver.", at: Date())
        }
        captureAccessDroppedEvents = count
    }

    public func setCaptureAccessState(_ state: CaptureAccessState) {
        guard captureAccessState != state else { return }
        captureAccessState = state
    }

    public func setCaptureAccessInForce(_ config: CaptureAccessConfig?) {
        guard captureAccessInForce != config else { return }
        captureAccessInForce = config
    }

    func isCaptureAccessRuleApplied(_ rule: CaptureAccessRule) -> Bool {
        guard let inForce = captureAccessInForce else {
            if case .policyRejected = captureAccessState { return false }
            return true
        }
        return inForce.applies(rule, asListedIn: settings.captureAccessRules)
    }

    public func receiveCaptureAccessEvents(_ events: [CaptureAccessEvent]) {
        guard !events.isEmpty, settings.captureAccessMode != .off else { return }
        captureAccessEvents = Array((events.reversed() + captureAccessEvents).prefix(Self.captureAccessEventLimit))
        for event in events {
            auditLog?.append("packet capture", Self.captureAccessSummary(event), at: event.at)
        }
        guard settings.notificationsEnabled, settings.notifyOnThreats, let newest = events.last else { return }
        let more = events.count > 1 ? " \(events.count - 1) more in eNGF." : ""
        postNotification(Self.captureAccessTitle(newest), Self.captureAccessSummary(newest) + more, "threat")
    }

    static func captureAccessTitle(_ event: CaptureAccessEvent) -> String {
        if event.denied { return "Packet capture denied" }
        switch event.reason {
        case .userRule: return "Packet capture by a program you denied"
        case .untrustedLauncher: return "Packet capture by a system tool another program started"
        default: return "Packet capture by an unknown program"
        }
    }

    static func captureAccessSummary(_ event: CaptureAccessEvent) -> String {
        let name = URL(fileURLWithPath: event.process.path).lastPathComponent
        let signed = event.process.signingID.map { " (\($0))" } ?? ""
        let verb = event.denied ? "was denied" : "opened"
        return "\(name)\(signed) \(verb) a capture device."
    }
}

extension CaptureAccessEvent {
    var denied: Bool { decision == .deny && enforced }
}

extension AppModel {
    @discardableResult
    public func setCaptureAccessRule(for process: CaptureProcess, allow: Bool) -> String? {
        guard let rule = CaptureAccessRule.naming(process, allow: allow) else {
            return "This program's path cannot be stored exactly, so no rule can name it."
        }
        var rules = settings.captureAccessRules
        rules.removeAll { $0.names(sameProgramAs: rule) }
        rules.insert(rule, at: 0)
        if rules.count > CaptureAccessConfig.maximumRules {
            guard let oldest = rules.last, oldest.allow else {
                return "The list holds \(CaptureAccessConfig.maximumRules) rules. Remove one before adding another."
            }
            rules.removeLast()
        }
        updateSettingsFromWindow { $0.captureAccessRules = rules }
        return nil
    }

    public func removeCaptureAccessRule(_ id: UUID) {
        updateSettingsFromWindow { $0.captureAccessRules.removeAll { $0.id == id } }
    }
}

extension CaptureAccessRule {
    static func naming(_ process: CaptureProcess, allow: Bool) -> CaptureAccessRule? {
        if let signingID = process.signingID, let teamID = process.teamID {
            let needsPath = allow && !process.isHardenedRuntime && !process.isPlatformBinary
            if !needsPath { return CaptureAccessRule(signingID: signingID, teamID: teamID, allow: allow) }
            guard process.pathIsExact else { return nil }
            return CaptureAccessRule(signingID: signingID, teamID: teamID, path: process.path, allow: allow)
        }
        if let signingID = process.signingID, process.isPlatformBinary {
            return CaptureAccessRule(signingID: signingID, allow: allow)
        }
        guard process.pathIsExact else { return nil }
        return CaptureAccessRule(path: process.path, allow: allow)
    }

    func names(sameProgramAs other: CaptureAccessRule) -> Bool {
        guard signingID == other.signingID, teamID == other.teamID else { return false }
        return (teamID != nil && signingID != nil) || path == other.path
    }

    var programTitle: String {
        if let signingID {
            let signed = teamID.map { "\(signingID) (\($0))" } ?? signingID
            return path.map { "\(signed), \($0)" } ?? signed
        }
        return path ?? ""
    }
}
