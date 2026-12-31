import Foundation
import ENGFCore

extension AppModel {
    func addLaunchRule(forProgramAt path: String, kind: LaunchRule.Kind, allow: Bool) -> String? {
        let app = AppIdentityResolver().identity(executablePath: path)
        switch LaunchRule.make(for: app, kind: kind, allow: allow, ownTeamID: OwnSignature.teamID, ownBundleID: FilterIPC.appBundleID) {
        case .failure(let refusal):
            return refusal.message
        case .success(let rule):
            if settings.launchRules.contains(where: { $0.hasSameContent(as: rule) }) { return nil }
            guard settings.launchRules.count < CaptureAccessConfig.maximumRules else {
                return tr("There are \(CaptureAccessConfig.maximumRules) rules already. Remove one first.")
            }
            if let refusal = policyRefusal(with: { $0.launchRules.append(rule) }) { return refusal }
            updateSettings(by: .user) { $0.launchRules.append(rule) }
            return settings.launchRules.contains { $0.id == rule.id } ? nil : Self.lockedRefusal
        }
    }

    nonisolated static var lockedRefusal: String { tr("Settings are locked. Unlock them in Settings, General, then try again.") }

    func removeLaunchRule(_ id: UUID) {
        updateSettingsFromWindow { $0.launchRules.removeAll { $0.id == id } }
    }

    private static let questionCapacity = 200

    func noteLaunchQuestion(_ question: LaunchQuestion, for id: String) {
        if launchQuestions.count >= Self.questionCapacity, launchQuestions[id] == nil,
           let oldest = launchQuestions.min(by: { $0.value.at < $1.value.at })?.key {
            launchQuestions[oldest] = nil
        }
        launchQuestions[id] = question
    }

    func askedLaunch(of alert: SecurityAlert) -> LaunchQuestion? {
        guard alert.kind == .launchAsked else { return nil }
        return launchQuestions[alert.id]
    }

    @concurrent static func launchAllowance(for question: LaunchQuestion) async -> Result<LaunchAllowance, LaunchAllowRefusal> {
        guard let allowance = LaunchAllowance(answering: question) else { return .failure(.nothingToNameItBy) }
        let current: String? = switch allowance.kind {
        case .program: AppIdentityResolver().identity(executablePath: question.path).signing.cdhash
        case .file: LaunchFiles.sha256(path: question.path)
        case .stamp: LaunchFiles.stamp(path: question.path)
        }
        let stopped = allowance.kind == .program ? allowance.value : allowance.kind == .file ? allowance.sha256 : allowance.stamp
        guard let current, current.lowercased() == stopped?.lowercased() else { return .failure(.changed) }
        return .success(allowance)
    }

    func allowLaunch(_ allowance: LaunchAllowance) -> String? {
        if settings.launchAllowances.contains(where: { $0.hasSameContent(as: allowance) }) { return nil }
        guard settings.launchAllowances.count < CaptureAccessConfig.maximumRules else {
            return tr("\(CaptureAccessConfig.maximumRules) programs are allowed already. Remove one in Settings first.")
        }
        if let refusal = policyRefusal(with: { $0.launchAllowances.append(allowance) }) { return refusal }
        updateSettings(by: .user) { $0.launchAllowances.append(allowance) }
        return settings.launchAllowances.contains { $0.id == allowance.id } ? nil : Self.lockedRefusal
    }

    func removeLaunchAllowance(_ id: UUID) {
        updateSettingsFromWindow { $0.launchAllowances.removeAll { $0.id == id } }
    }


    func noteAddedLaunchRules(before: AppSettings) {
        let added = settings.launchRules.filter { rule in !rule.allow && !before.launchRules.contains { $0.hasSameContent(as: rule) } }
        guard !added.isEmpty else { return }
        for rule in added {
            let alert = SystemNoticeFindings.finding(forAdded: rule, at: clock())
            raiseSticky(alert, keepFirstDate: false)
            auditLog?.append(Localization.inEnglish { alert.kind.title.lowercased() }, alert.message, at: alert.occurredAt)
        }
        refreshSecurityIntelligence(now: clock())
    }
}
