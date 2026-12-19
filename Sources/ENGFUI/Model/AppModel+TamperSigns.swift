import Foundation
import ENGFCore

extension AppModel {
    static let selfCheckRecheckDelay: Duration = .seconds(120)


    public func recordFailedUnlock(reason: String, at date: Date? = nil) {
        let now = date ?? clock()
        failedUnlocks.recordFailure(at: now)
        auditLog?.append(FailedUnlockTally.failedEvent, String(reason.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.prefix(200)), at: now)
    }

    func recordSuccessfulUnlock() {
        guard failedUnlocks.count > 0 else { return }
        failedUnlocks.recordSuccess()
        auditLog?.append(FailedUnlockTally.succeededEvent, "after failed attempts", at: clock())
    }


    func noteConfigurationChange(_ kind: ConfigurationChange.Kind, at date: Date? = nil) {
        let now = date ?? clock()
        lastConfigurationChange = ConfigurationChange(kind: kind, time: now)
        if kind != .rules { auditLog?.append(ConfigurationChange.event, kind.rawValue, at: now) }
        noteVersionChange()
    }

    func restoreTamperSigns() {
        guard let auditLog else { return }
        let hadEvents = failedUnlocks.count > 0 || lastConfigurationChange != nil
        Task { [weak self] in
            let records = await Task.detached { auditLog.entries(limit: 5_000) }.value
            guard let self, !hadEvents else { return }
            if self.failedUnlocks.count == 0 { self.failedUnlocks = FailedUnlockTally.replay(records) }
            if self.lastConfigurationChange == nil { self.lastConfigurationChange = ConfigurationChange.last(in: records) }
        }
    }


    public func runSelfIntegrityCheck(isRecheck: Bool = false) async {
        guard let gather = selfCheckInputs else { return }
        let outcome = SelfIntegrity.decide(await gather())
        applySelfCheck(outcome, at: clock())
        if !isRecheck, outcome.isVersionOnly {
            tasks.append(Task { [weak self] in
                try? await Task.sleep(for: Self.selfCheckRecheckDelay)
                guard !Task.isCancelled else { return }
                await self?.runSelfIntegrityCheck(isRecheck: true)
            })
        }
    }

    func receive(status new: FilterStatus) {
        let wasFiltering = status.isFiltering
        status = new
        guard new.isFiltering, !wasFiltering, selfCheckOutcome?.isVersionOnly == true else { return }
        selfCheckRechecked = false
        tasks.append(Task { [weak self] in await self?.runSelfIntegrityCheck() })
    }

    func applySelfCheck(_ outcome: SelfIntegrity.Outcome, at date: Date) {
        selfCheckOutcome = outcome
        let entry = SelfIntegrity.auditEntry(for: outcome)
        if case .failed(let problems) = outcome {
            guard !outcome.isVersionOnly || selfCheckRechecked else {
                selfCheckRechecked = true
                auditLog?.append("self check", "Version difference at launch, checked again in a while: " + entry.detail, at: date)
                return
            }
            selfIntegrityAlert = SelfIntegrity.alert(for: problems, at: date)
        } else {
            selfIntegrityAlert = nil
        }
        auditLog?.append(entry.event, entry.detail, at: date)
    }
}
