import Testing
import Foundation
import ENGFCore
@testable import ENGFUI

@Suite("Quit confirmation")
struct QuitConfirmationTests {
    @Test func alertModeWarnsThatAlertsAreAllowed() {
        let text = AppModel.quitMessage(status: .active, filterEnabled: true, mode: .alert, showAlerts: true)
        #expect(text.contains("would show an alert are allowed"))
    }

    @Test func alertModeWithAlertsOffOnlyKeepsRules() {
        #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .alert, showAlerts: false) == "Rules keep applying while eNGF is closed.")
    }

    @Test func silentModes() {
        #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .silentDeny, showAlerts: true).contains("Silent Deny"))
        #expect(AppModel.quitMessage(status: .active, filterEnabled: true, mode: .silentAllow, showAlerts: true) == "Rules keep applying while eNGF is closed.")
    }

    @Test func notFiltering() {
        let expected = "eNGF stops showing connections until it opens again."
        #expect(AppModel.quitMessage(status: .monitoringOnly, filterEnabled: true, mode: .alert, showAlerts: true) == expected)
        #expect(AppModel.quitMessage(status: .active, filterEnabled: false, mode: .silentDeny, showAlerts: true) == expected)
    }

    @Test func askBeforeQuittingDefaultsOnAndDecodesFromOlderSettings() throws {
        #expect(AppSettings().askBeforeQuitting)
        let old = try JSONDecoder().decode(AppSettings.self, from: Data("{\"showAlerts\":false}".utf8))
        #expect(old.askBeforeQuitting)
    }
}
