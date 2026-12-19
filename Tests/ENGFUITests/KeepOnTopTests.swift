import Testing
import AppKit
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Keep on Top and modal windows")
struct KeepOnTopTests {
    private func window(id: String) -> NSWindow {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 300), styleMask: [.titled], backing: .buffered, defer: true)
        window.identifier = NSUserInterfaceItemIdentifier(id)
        return window
    }

    @Test func turningKeepOnTopOffPutsTheMainWindowBackAtTheNormalLevel() throws {
        let model = AppModel(store: try Store(location: .memory))
        let main = window(id: "\(AppModel.mainWindowID)-AppWindow-1")
        let editor = window(id: AppModel.ruleEditorWindowID)
        editor.level = .floating

        model.settings.windowStaysOnTop = true
        model.applyKeepOnTop(to: [main, editor])
        #expect(main.level == .floating)

        model.settings.windowStaysOnTop = false
        model.applyKeepOnTop(to: [main, editor])
        #expect(main.level == .normal)
        #expect(editor.level == .floating)
    }

    @Test func levelFollowsTheSetting() {
        #expect(AppModel.mainWindowLevel(staysOnTop: true) == .floating)
        #expect(AppModel.mainWindowLevel(staysOnTop: false) == .normal)
    }

    @Test func modalWindowsStayAboveEveryWindowOfENGF() {
        let alert = NSAlert()
        VisibleModal.prepare(alert.window)
        #expect(alert.window.level == VisibleModal.level)
        #expect(!alert.window.hidesOnDeactivate)
        #expect(alert.window.collectionBehavior.contains(.moveToActiveSpace))
        for level in [AppModel.mainWindowLevel(staysOnTop: true), AlertPanelPolicy.level(editingAlert: false),
                      AlertPanelPolicy.level(editingAlert: true), .floating, .modalPanel] {
            #expect(VisibleModal.level > level)
        }
    }
}
