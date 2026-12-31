import Testing
import Foundation
import ENGFCore
@testable import ENGFUI

@Suite("Quit confirmation")
struct QuitConfirmationTests {
    @Test func alertModeWarnsThatAlertsAreAllowed() {
        let text = AppModel.quitMessage(status: .active, filterEnabled: true, mode: .alert, showAlerts: true, blocksWhenClosed: false)
        #expect(text.contains("would show an alert are allowed"))
    }

    @Test func alertModeWithAlertsOffOnlyKeepsRules() {
        #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .alert, showAlerts: false, blocksWhenClosed: false) == "Rules keep applying while eNGF is closed.")
    }

    @Test func alertModeSaysWhatIsBlockedWhenChosen() {
        for alerts in [true, false] {
            #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .alert, showAlerts: alerts, blocksWhenClosed: true)
                == "Rules keep applying, and connections eNGF would ask about are blocked until it opens again.")
        }
        #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .silentAllow, showAlerts: true, blocksWhenClosed: true) == "Rules keep applying while eNGF is closed.")
    }

    @MainActor @Test func theWarningFollowsTheRulesForAppleServices() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.setMode(.alert)
        #expect(m.wouldBlockAppleServices)
        m.insertAppleServices()
        #expect(!m.wouldBlockAppleServices)
        #expect(!m.engineConfiguration.deniesWithoutApp)
        m.updateSettings { $0.blocksWhenClosed = true }
        #expect(m.engineConfiguration.deniesWithoutApp)
    }

    @Test func silentModes() {
        #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .silentDeny, showAlerts: true, blocksWhenClosed: false).contains("Silent Deny"))
        #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .silentAllow, showAlerts: true, blocksWhenClosed: false) == "Rules keep applying while eNGF is closed.")
    }

    @Test func notFiltering() {
        let expected = "eNGF stops showing connections until it opens again."
        #expect(AppModel.quitMessage(status: .monitoringOnly, filterEnabled: true, mode: .alert, showAlerts: true, blocksWhenClosed: false) == expected)
        #expect(AppModel.quitMessage(status: .active, filterEnabled: false, mode: .silentDeny, showAlerts: true, blocksWhenClosed: false) == expected)
    }

    @Test func askBeforeQuittingDefaultsOnAndDecodesFromOlderSettings() throws {
        #expect(AppSettings().askBeforeQuitting)
        let old = try JSONDecoder().decode(AppSettings.self, from: Data("{\"showAlerts\":false}".utf8))
        #expect(old.askBeforeQuitting)
    }
}
