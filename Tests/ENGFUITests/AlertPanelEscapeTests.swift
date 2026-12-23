import AppKit
import SwiftUI
import Testing
@testable import ENGFUI

@MainActor
@Suite("Escape in the alert panel") struct AlertPanelEscapeTests {
    private func panel(onClose: @escaping () -> Void) -> AlertPanel {
        let panel = AlertPanel.make(width: 400, level: .floating)
        panel.observeOwnEvents()
        panel.onClose = onClose
        return panel
    }

    private func escape(in panel: AlertPanel) throws -> NSEvent {
        try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: panel.windowNumber,
                                      context: nil, characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: false, keyCode: 53))
    }

    @Test func escapeDoesNotCloseThePanel() throws {
        var closed = false
        let panel = panel { closed = true }
        defer { panel.orderOut(nil) }
        panel.orderFrontRegardless()
        panel.sendEvent(try escape(in: panel))
        panel.cancelOperation(nil)
        #expect(!closed)
        #expect(panel.isVisible)
    }

    @Test func escapeStillReachesTheCardsDeny() async throws {
        var denied = 0
        let panel = panel {}
        defer { panel.orderOut(nil) }
        panel.contentViewController = NSHostingController(rootView: Button("Deny") { denied += 1 }.keyboardShortcut(.cancelAction).frame(width: 200, height: 80))
        panel.orderFrontRegardless()
        panel.makeKey()
        try await Task.sleep(for: .milliseconds(200))
        panel.sendEvent(try escape(in: panel))
        try await Task.sleep(for: .milliseconds(100))
        #expect(denied == 1)
        #expect(panel.isVisible)
    }

    @Test func theCloseButtonStillClosesIt() {
        var closed = false
        let panel = panel { closed = true }
        panel.orderFrontRegardless()
        panel.performClose(nil)
        #expect(closed)
    }
}
