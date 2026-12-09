import AppKit
import Testing
@testable import ENGFUI

@MainActor
@Suite("Alert bubble") struct AlertBubbleTests {
    @Test func standsInOnlyForAPanelPutAsideWhileAlertsWait() {
        #expect(AlertPanelController.showsBubble(waiting: 3, enabled: true, minimized: true, closedByUser: false))
        #expect(AlertPanelController.showsBubble(waiting: 1, enabled: true, minimized: false, closedByUser: true))
        #expect(!AlertPanelController.showsBubble(waiting: 3, enabled: true, minimized: false, closedByUser: false))
        #expect(!AlertPanelController.showsBubble(waiting: 0, enabled: true, minimized: true, closedByUser: true))
        #expect(!AlertPanelController.showsBubble(waiting: 3, enabled: false, minimized: true, closedByUser: false))
    }

    @Test func saysHowManyWait() {
        #expect(AlertBubbleView.title(waiting: 1) == "1 alert waiting")
        #expect(AlertBubbleView.title(waiting: 6) == "6 alerts waiting")
    }

    @Test func keepsItsPlaceOnAnyScreenAndStaysInside() {
        let size = NSSize(width: 260, height: 60), inset = CGSize(width: 12, height: 12)
        let main = NSRect(x: 0, y: 0, width: 1920, height: 1050), left = NSRect(x: -1440, y: 100, width: 1440, height: 900)

        #expect(AlertBubblePanel.origin(size: size, in: main, inset: inset) == NSPoint(x: 1648, y: 12))
        #expect(AlertBubblePanel.origin(size: size, in: left, inset: inset) == NSPoint(x: -272, y: 112))
        #expect(AlertBubblePanel.origin(size: size, in: left, inset: CGSize(width: 1800, height: 2000)) == NSPoint(x: -1440, y: 940))
    }
}
