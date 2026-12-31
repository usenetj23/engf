import AppKit
import Testing
@testable import ENGFUI

@MainActor @Suite("Windows on the real screen") struct RealWindowTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_WINDOW_TESTS"] == "1", "Shows an alert for a moment"))
    func aRealAlertOnTheScreenIsSeen() {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.finishLaunching()
        let window = ControlQuestionAlert.make(ControlQuestion(change: "Test of eNGF, closes by itself.", details: ["x"]), caller: []).window
        func waits(until isSeen: Bool) -> Bool {
            let end = Date() + 4
            while Date() < end {
                if let event = app.nextEvent(matching: .any, until: Date() + 0.05, inMode: .default, dequeue: true) { app.sendEvent(event) }
                if ControlQuestionAlert.isShownWhole(window) == isSeen { return true }
            }
            return false
        }
        window.center()
        window.orderFrontRegardless()
        #expect(waits(until: true))
        window.orderOut(nil)
        #expect(waits(until: false))
    }
}
