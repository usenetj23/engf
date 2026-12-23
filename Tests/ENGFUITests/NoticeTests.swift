import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Notices") struct NoticeTests {
    private func make() -> (AppModel, () -> [String]) {
        let model = AppModel(store: try! Store(location: .memory))
        let posted = Posted()
        model.postNotification = { title, _, _ in posted.titles.append(title) }
        return (model, { posted.titles })
    }

    private final class Posted { var titles: [String] = [] }

    private func connection(_ source: Verdict.Source, reason: String = "", action: RuleAction = .deny) -> Connection {
        Connection(app: T.browser, endpoint: Endpoint(host: "a.chat.example", ip: "203.0.113.1", port: 443, transport: .tcp),
                   verdict: Verdict(action: action, source: source, reason: reason))
    }

    @Test func anUnansweredAlertIsNotifiedOnceAWhile() {
        let (model, titles) = make()
        let c = connection(.oneTimeDecision, reason: Verdict.unansweredReason(allowed: false))
        model.noticeDecision(c)
        model.noticeDecision(c)
        #expect(titles() == ["Alert not answered"])
    }

    @Test func anAnswerFromTheUserIsNot() {
        let (model, titles) = make()
        model.noticeDecision(connection(.oneTimeDecision, reason: "Denied by you"))
        #expect(titles().isEmpty)
    }

    @Test func silentDecisionsAreNotifiedOnlyWhenAsked() {
        let (model, titles) = make()
        let c = connection(.modeDefault(.silentDeny))
        model.noticeDecision(c)
        #expect(titles().isEmpty)
        model.updateSettings { $0.notifyOnSilentDecisions = true }
        model.noticeDecision(c)
        #expect(titles() == ["Decided without asking"])
    }

    @Test func theMasterSwitchSilencesEverything() {
        let (model, titles) = make()
        model.updateSettings { $0.notificationsEnabled = false }
        model.noticeListFailure("List", "no network")
        model.noticeDecision(connection(.oneTimeDecision, reason: Verdict.unansweredReason(allowed: false)))
        #expect(titles().isEmpty)
    }

    @Test func aDecisionReportedLateIsNotNotifiedButOneThatWaitedForItsAnswerIs() {
        let (model, titles) = make()
        var c = connection(.oneTimeDecision, reason: Verdict.unansweredReason(allowed: false))
        c.lastSeen = Date().addingTimeInterval(-3_600)
        model.noticeDecision(c)
        #expect(titles().isEmpty)
        c.lastSeen = Date().addingTimeInterval(-TimeInterval(model.settings.alertTimeout) - 5)
        model.noticeDecision(c)
        #expect(titles() == ["Alert not answered"])
    }

    @Test func anAlertThatWaitedThroughSleepIsNotified() {
        let (model, titles) = make()
        model.startedAt = Date().addingTimeInterval(-7_200)
        var c = connection(.oneTimeDecision, reason: Verdict.unansweredReason(allowed: false))
        c.lastSeen = Date().addingTimeInterval(-3_600)
        model.noticeDecision(c)
        #expect(titles() == ["Alert not answered"])
    }
}
