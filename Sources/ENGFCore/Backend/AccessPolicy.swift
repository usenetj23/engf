import ENGFRust
import Foundation

final class AccessPolicy: @unchecked Sendable {
    let config: CaptureAccessConfig
    let policy: OpaquePointer?

    init(_ config: CaptureAccessConfig) {
        self.config = config
        policy = RuleWire.written { $0.policy(config) }.read(engf_access_new)
    }

    deinit { engf_access_free(policy) }

    func capture(_ process: CaptureProcess) -> CaptureAccessVerdict {
        var out = EngfAccessVerdict()
        let wire = RuleWire.written { $0.process(process) }
        guard wire.read({ engf_access_capture(policy, $0, $1, &out) }), let reason = CaptureAccessReason(wireCode: out.reason) else {
            let denies = config.mode == .enforce
            return CaptureAccessVerdict(decision: denies ? .deny : .allow, reason: .unknownProgram, wouldDeny: !denies, isNotable: true)
        }
        return CaptureAccessVerdict(decision: out.denies ? .deny : .allow, reason: reason, wouldDeny: out.would_deny, isNotable: out.is_notable)
    }

    func allows(_ process: CaptureProcess, changing place: ProtectedPlaces.Place) -> Bool {
        RuleWire.written { $0.process(process) }.read { engf_access_may_change(policy, place == .app, $0, $1) }
    }

    func allows(_ process: CaptureProcess, reading store: SecretStore, of places: SecretPlaces) -> Bool {
        RuleWire.written { $0.process(process) }.read { engf_access_may_read(policy, places.handle.pointer, store.number, $0, $1) }
    }

    func allowsEncryption(by process: CaptureProcess) -> Bool {
        RuleWire.written { $0.process(process) }.read { engf_access_may_encrypt(policy, $0, $1) }
    }

    func isOwn(_ process: CaptureProcess) -> Bool {
        RuleWire.written { $0.process(process) }.read { engf_access_is_own(policy, $0, $1) }
    }

    func weakens(comparedTo old: AccessPolicy) -> Bool { engf_access_weakens(policy, old.policy) }
}

extension CaptureProcess {
    func hangsOnProof<Answer: Equatable>(_ answer: (CaptureProcess) -> Answer) -> Bool {
        guard isNameProven == nil else { return false }
        var proven = self
        proven.isNameProven = true
        return answer(self) != answer(proven)
    }
}

final class RecentReports {
    private let recent: OpaquePointer

    init(interval: TimeInterval) { recent = engf_recent_new(interval, FilterLimits.captureAccessDedup) }
    deinit { engf_recent_free(recent) }

    func isDue(_ key: String, at now: Date) -> Bool {
        var key = key
        return key.withUTF8 { engf_recent_is_due(recent, $0.baseAddress, $0.count, now.timeIntervalSinceReferenceDate) }
    }
}

extension CaptureAccessReason {
    init?(wireCode: UInt8) {
        let all: [CaptureAccessReason] = [.off, .userRule, .ownProgram, .platformBinary, .unknownProgram, .untrustedLauncher]
        guard all.indices.contains(Int(wireCode)) else { return nil }
        self = all[Int(wireCode)]
    }
}

extension RuleWire {
    private mutating func mode(_ mode: CaptureAccessMode) {
        switch mode { case .off: byte(0); case .monitor: byte(1); case .enforce: byte(2) }
    }

    mutating func accessRule(_ rule: CaptureAccessRule) {
        optionalText(rule.signingID); optionalText(rule.teamID); optionalText(rule.path); flag(rule.allow)
        optionalExactText(rule.place)
    }

    mutating func policy(_ config: CaptureAccessConfig) {
        mode(config.mode); mode(config.protectionMode); mode(config.secretsMode); flag(config.asksAfterSecretRead)
        list(config.rules) { $0.accessRule($1) }
        list(config.secretRules) { $0.accessRule($1) }
        mode(config.encryptionMode); list(config.encryptionRules) { $0.accessRule($1) }
        mode(config.envFileMode); list(config.envFileRules) { $0.accessRule($1) }
        flag(config.systemNotices); flag(config.followsProcesses); flag(config.watchesCanaries); flag(config.watchesAutostart); flag(config.watchesTellingLaunches)
        optionalText(config.ownTeamID); text(config.ownBundleID)
    }

    mutating func process(_ process: CaptureProcess) {
        text(process.path); optionalText(process.signingID); optionalText(process.teamID)
        flag(process.isPlatformBinary); flag(process.isHardenedRuntime); flag(process.launchedByLaunchd); flag(process.runsAsRoot); flag(process.pathIsExact); flag(process.isNameProven ?? false)
        switch process.responsibility {
        case .itself: byte(0)
        case .other(let other):
            byte(1)
            text(other.path); optionalText(other.signingID); optionalText(other.teamID)
            flag(other.isPlatformBinary); flag(other.launchedByLaunchd); flag(other.runsAsRoot)
        case .unknown: byte(2)
        }
    }
}
