import Foundation
import ENGFCore

extension AppModel {
    func noteLayout(_ beginning: () throws -> Void) rethrows {
        noteInHistory(.hold)
        try beginning()
        noteInHistory(.note)
    }

    func observeRuleChange() {
        guard isLoaded, !isRestoringRules, !isChangingRulesUnasked else { return }
        noteInHistory(.observe)
    }

    func changeRulesUnasked(_ change: () -> Void) {
        guard isLoaded, !isRestoringRules, !isChangingRulesUnasked, !isChangingRulesTogether else { return change() }
        observeRuleChange()
        isChangingRulesUnasked = true
        defer { isChangingRulesUnasked = false }
        change()
        noteInHistory(.absorb)
    }

    func startRuleHistoryAnew() { noteInHistory(.forget) }

    private func noteInHistory(_ note: LiveSetup.HistoryNote) {
        guard !isSetupLost else { return }
        do {
            let next = try liveSetup.note(note)
            if next != ruleSteps { ruleSteps = next }
        } catch { log.error("undo did not take a note: \(String(describing: error), privacy: .public)") }
    }

    var undoRuleTitle: String? { ruleSteps.undo?.summary }
    var redoRuleTitle: String? { ruleSteps.redo?.summary }

    func undoRuleChange() { takeStep(isRedo: false) }
    func redoRuleChange() { takeStep(isRedo: true) }

    private func takeStep(isRedo: Bool) {
        guard (isRedo ? ruleSteps.redo : ruleSteps.undo) != nil, permitsChange(by: .user), !isSetupLost,
              let next = try? liveSetup.nextStep(isRedo: isRedo) else { return }
        (isRestoringRules, isRestoringOrder) = (true, next.order != nil)
        defer { (isRestoringRules, isRestoringOrder) = (false, false) }
        changeRulesTogether { savingRuleSet { putBack(next, isRedo: isRedo) } }
    }

    private func isRunning(_ rule: Rule) -> Bool {
        rule.untilQuitApp.map { app in flows.values.contains { $0.isLive && app.matches($0.app) } } ?? false
    }

    private func putBack(_ step: LiveSetup.NextStep, isRedo: Bool) {
        let previous = rules, previousLists = hostGroups, previousRules = Set(rules.map(\.id)), subscribed = subscribedRuleIDs, previousOrder = evaluationOrder
        guard changeSetup([.step(isRedo: isRedo, running: step.returning.filter(isRunning).map(\.id))], by: .app, isPart: true) else { return }
        if (previousOrder == nil) != (evaluationOrder == nil) {
            let moved = rulesChangingAutomaticSection(from: previous)
            savedOrder = previousOrder?.filter { !moved.contains($0) }
        }
        let gone = previousRules.subtracting(rules.map(\.id)).subtracting(subscribed)
        recordSyncDeletions(gone, merged: isRedo ? mergedAway(previous.filter { gone.contains($0.id) }, lists: previousLists) : [])
        clearSyncDeletions(for: rules.map(\.id))
        if !isTopToBottom, let saved = savedOrder, let order = step.order { savedOrder = keeping(saved, in: order) }
        reconcileOrder()
        if let selected = selectedRuleID, rule(id: selected) == nil { selectedRuleID = nil }
        reconcileNewAppRules(answers: isRedo ? Set(rules.map(\.id)).subtracting(previousRules) : [])
        noteInHistory(.absorb)
        pushConfiguration()
    }
}
