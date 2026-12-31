import Foundation
import ENGFCore

extension AppModel {
    static let captureAccessEventLimit = 50

    func captureAccessConfig(ownTeamID: String?) -> CaptureAccessConfig {
        CaptureAccessConfig(mode: settings.captureAccessMode, rules: settings.captureAccessRules,
                            ownTeamID: ownTeamID, ownBundleID: FilterIPC.appBundleID,
                            protectionMode: settings.fileProtectionMode, systemNotices: settings.systemNoticesEnabled,
                            followsProcesses: settings.processTreeEnabled, secretsMode: settings.secretAccessMode,
                            secretRules: settings.secretAccessRules, asksAfterSecretRead: settings.asksAfterSecretRead,
                            watchesCanaries: watchesCanariesLive, canaryPaths: watchesCanariesLive ? canaryPaths : [],
                            watchesAutostart: settings.autostartWatchEnabled,
                            blocksLaunches: settings.launchBlockingEnabled, launchRules: settings.launchRules,
                            asksBeforeUnnotarized: settings.launchAskEnabled, launchAllowances: settings.launchAllowances,
                            watchesTellingLaunches: settings.tellingLaunchesEnabled,
                            encryptionMode: settings.encryptionMode, encryptionRules: settings.encryptionRules,
                            envFileMode: settings.secretAccessMode == .off ? .off : settings.envFileMode, envFileRules: settings.envFileRules)
    }

    var watchesCanariesLive: Bool { settings.tripwireCanariesEnabled && settings.canaryWatchEnabled }

    var usesEndpointExtension: Bool {
        settings.captureAccessMode != .off || settings.fileProtectionMode != .off || settings.systemNoticesEnabled
            || settings.processTreeEnabled || settings.secretAccessMode != .off || watchesCanariesLive
            || settings.autostartWatchEnabled || settings.launchBlockingEnabled || settings.launchAskEnabled
            || settings.tellingLaunchesEnabled || settings.encryptionMode != .off
    }

    func syncCaptureAccess() {
        if settings.captureAccessMode == .off {
            captureAccessEvents = []
            captureAccessDroppedEvents = 0
        }
        if settings.secretAccessMode == .off { secretReaders = [] }
        if settings.secretAccessMode == .off || settings.envFileMode == .off { envFileReaders = [] }
        if !usesEndpointExtension { captureAccessLostEvents = 0 }
        noteTooLongPolicy()
        guard let onCaptureAccessChanged, !storeUnreadable else { return }
        if !damagedSettings.ofEndpoint.isEmpty {
            guard usesEndpointExtension, !connectedDespiteDamage else { return }
            connectedDespiteDamage = true
        }
        onCaptureAccessChanged(usesEndpointExtension ? captureAccessConfig(ownTeamID: nil) : nil)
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

    public func setCaptureAccessLost(_ count: Int) {
        guard count != captureAccessLostEvents, usesEndpointExtension || count == 0 else { return }
        if count > captureAccessLostEvents {
            auditLog?.append("packet capture", "macOS dropped \(count - captureAccessLostEvents) events before the extension saw them.", at: Date())
        }
        captureAccessLostEvents = count
    }

    public func setCaptureAccessState(_ state: CaptureAccessState) {
        guard captureAccessState != state else { return }
        captureAccessState = state
    }

    public func setCaptureAccessInForce(_ config: CaptureAccessConfig?) {
        guard captureAccessInForce != config else { return }
        captureAccessInForce = config
        if config == nil, !usesEndpointExtension { resumePausedPrograms() }
    }

    func isCaptureAccessRuleApplied(_ rule: CaptureAccessRule, in list: CaptureRuleList = .capture) -> Bool {
        guard let inForce = captureAccessInForce else {
            if case .policyRejected = captureAccessState { return false }
            return true
        }
        return inForce.applies(rule, asListedIn: settings[keyPath: list.settings], of: list.policy)
    }

    public func receiveCaptureAccessEvents(_ events: [CaptureAccessEvent]) {
        guard !events.isEmpty, settings.captureAccessMode != .off else { return }
        captureAccessEvents = Array((events.reversed() + captureAccessEvents).prefix(Self.captureAccessEventLimit))
        for event in events {
            auditLog?.append("packet capture", Localization.inEnglish { Self.captureAccessSummary(event) }, at: event.at)
        }
        guard settings.notificationsEnabled, settings.notifyOnThreats, let newest = events.last else { return }
        let more = events.count > 1 ? " " + tr("\(events.count - 1) more in eNGF.") : ""
        postNotification(Self.captureAccessTitle(newest), Self.captureAccessSummary(newest) + more, "threat")
    }

    static func captureAccessTitle(_ event: CaptureAccessEvent) -> String {
        if event.denied { return tr("Packet capture denied") }
        switch event.reason {
        case .userRule: return tr("Packet capture by a program you denied")
        case .untrustedLauncher: return tr("Packet capture by a system tool another program started")
        default: return tr("Packet capture by an unknown program")
        }
    }

    static func captureAccessSummary(_ event: CaptureAccessEvent) -> String {
        let name = URL(fileURLWithPath: event.process.path).lastPathComponent
        let signed = event.process.signingID.map { " (\($0))" } ?? ""
        return event.denied ? tr("\(name)\(signed) was denied a capture device.") : tr("\(name)\(signed) opened a capture device.")
    }
}

enum CaptureRuleList: Sendable {
    case capture, secrets, encryption, envFiles

    var settings: WritableKeyPath<AppSettings, [CaptureAccessRule]> {
        switch self { case .capture: \.captureAccessRules; case .secrets: \.secretAccessRules; case .encryption: \.encryptionRules; case .envFiles: \.envFileRules }
    }
    var policy: WritableKeyPath<CaptureAccessConfig, [CaptureAccessRule]> {
        switch self { case .capture: \.rules; case .secrets: \.secretRules; case .encryption: \.encryptionRules; case .envFiles: \.envFileRules }
    }
}

extension CaptureAccessEvent {
    var denied: Bool { decision == .deny && enforced }
}

extension AppModel {
    @discardableResult
    func setCaptureAccessRule(for process: CaptureProcess, allow: Bool, in list: CaptureRuleList = .capture, place: String? = nil, fromFinding: Bool = false) -> String? {
        guard let rule = CaptureAccessRule.naming(process, allow: allow, place: place) else {
            return tr("This program's path cannot be stored exactly, so no rule can name it.")
        }
        var rules = settings[keyPath: list.settings]
        let isStricter = !allow && rules.contains { $0.names(sameProgramAs: rule) }
        rules.removeAll { $0.names(sameProgramAs: rule) }
        rules.insert(rule, at: 0)
        guard rules.count <= CaptureAccessConfig.maximumRules else {
            return tr("The list holds \(CaptureAccessConfig.maximumRules) rules. Remove one before adding another.")
        }
        if !isStricter, let refusal = policyRefusal(with: { $0[keyPath: list.policy] = rules }) { return refusal }
        guard fromFinding else {
            updateSettingsFromWindow { $0[keyPath: list.settings] = rules }
            return nil
        }
        updateSettings(by: .user) { $0[keyPath: list.settings] = rules }
        return settings[keyPath: list.settings].contains { $0.id == rule.id } ? nil : Self.lockedRefusal
    }

    private func noteTooLongPolicy() {
        let config = captureAccessConfig(ownTeamID: nil)
        guard usesEndpointExtension, let size = EndpointIPC.encode(config)?.count, size > CaptureAccessConfig.maximumEncodedSize else {
            hasTooLongPolicy = false
            return
        }
        guard !hasTooLongPolicy else { return }
        hasTooLongPolicy = true
        func bytes(_ rules: some Encodable) -> Int { EndpointIPC.encode(rules)?.count ?? 0 }
        let sections = [(tr("Packet Capture Access"), bytes(config.rules)), (tr("Passwords and Keys"), bytes(config.secretRules) + bytes(config.envFileRules)),
                        (tr("Files Encrypted Quickly"), bytes(config.encryptionRules)),
                        (tr("Programs That May Not Open"), bytes(config.launchRules)), (tr("Downloaded Programs"), bytes(config.launchAllowances))]
        let largest = sections.max { $0.1 < $1.1 }?.0 ?? ""
        let message = tr("They take \(size.formatted()) bytes, and \(CaptureAccessConfig.maximumEncodedSize.formatted()) are possible. The previous rules stay in force. Remove some in Settings, Protection, \(largest).")
        fail(tr("There are too many rules for programs"), message)
        auditLog?.append("endpoint policy", "The rules for programs take \(size) bytes, more than the extension takes. The previous ones stay in force.", at: clock())
    }

    func policyRefusal(with change: (inout CaptureAccessConfig) -> Void) -> String? {
        var config = captureAccessConfig(ownTeamID: nil)
        let before = EndpointIPC.encode(config)?.count ?? 0
        change(&config)
        guard let size = EndpointIPC.encode(config)?.count, size > CaptureAccessConfig.maximumSizeOfRules, size > before else { return nil }
        return tr("The rules together are too long. Remove one before adding another.")
    }

    func removeCaptureAccessRule(_ id: UUID, in list: CaptureRuleList = .capture) {
        updateSettingsFromWindow { $0[keyPath: list.settings].removeAll { $0.id == id } }
    }
}

extension CaptureAccessRule {
    static func naming(_ process: CaptureProcess, allow: Bool, place: String? = nil) -> CaptureAccessRule? {
        var rule = everywhere(process, allow: allow)
        if let place, process.isTool { rule?.place = place }
        return rule
    }

    private static func everywhere(_ process: CaptureProcess, allow: Bool) -> CaptureAccessRule? {
        if let signingID = process.signingID, let teamID = process.teamID, !allow || process.isNameProven == true {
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
        guard signingID == other.signingID, teamID == other.teamID, place.map({ Array($0.utf8) }) == other.place.map({ Array($0.utf8) }) else { return false }
        return (teamID != nil && signingID != nil) || path == other.path
    }

    var programTitle: String {
        let signed = signingID.map { id in teamID.map { "\(id) (\($0))" } ?? id }
        return [signed, path, place].compactMap(\.self).joined(separator: ", ")
    }
}

struct EnvFileReader: Hashable, Identifiable {
    var process: CaptureProcess
    var place: String
    var id: String { process.reportKey + "|" + place }

    var title: String { "\(AppModel.programName(process.path)), \(place)" }

    func isDecided(by rules: [CaptureAccessRule]) -> Bool {
        [true, false].contains { allow in
            CaptureAccessRule.naming(process, allow: allow, place: place).map { named in rules.contains { $0.names(sameProgramAs: named) } } ?? false
        }
    }
}
