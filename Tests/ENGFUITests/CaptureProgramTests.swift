import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor struct CaptureProgramTests {
    @Test func onlyAnAppBundleOpensCaptures() {
        let m = AppModel.preview
        #expect(m.captureApp == nil)
        m.updateSettings(by: .user) { $0.detonationAnalyzerPath = "/usr/local/bin/analyze" }
        #expect(m.captureApp == nil)
        m.updateSettings(by: .user) { $0.detonationAnalyzerPath = "/Applications/Tracexy.app" }
        #expect(m.captureApp?.lastPathComponent == "Tracexy.app")
    }
}
