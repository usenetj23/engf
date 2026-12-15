import AppKit
import Testing
@testable import ENGFUI

@MainActor
@Suite("Full screen") struct FullScreenTests {
    private let displays = [CGRect(x: 0, y: 0, width: 1920, height: 1080), CGRect(x: 1920, y: 0, width: 1440, height: 900)]
    private let menuBar = 24

    @Test func aFullScreenSpaceOrAHiddenMenuBarCounts() {
        #expect(FullScreen.isFullScreen([.fullScreen, .autoHideDock, .autoHideMenuBar]))
        #expect(FullScreen.isFullScreen([.hideDock, .hideMenuBar]))
        #expect(!FullScreen.isFullScreen([]))
        #expect(!FullScreen.isFullScreen([.autoHideDock, .autoHideMenuBar]))
    }

    @Test func aWindowOverTheMenuBarThatFillsADisplayCounts() {
        #expect(FullScreen.fills([(bounds: displays[1], layer: 1000)], displays: displays, menuBarLayer: menuBar))
    }

    @Test func anOrdinaryOrSmallerWindowDoesNot() {
        #expect(!FullScreen.fills([(bounds: displays[0], layer: 0)], displays: displays, menuBarLayer: menuBar))
        #expect(!FullScreen.fills([(bounds: CGRect(x: 0, y: 0, width: 800, height: 600), layer: 1000)], displays: displays, menuBarLayer: menuBar))
    }

    @Test func alertsWaitWhileFullScreenUnlessTheUserAsks() {
        #expect(AlertPanelController.holds(fullScreen: true, askedFor: false))
        #expect(!AlertPanelController.holds(fullScreen: true, askedFor: true))
        #expect(!AlertPanelController.holds(fullScreen: false, askedFor: false))
    }

    @Test func aRequestFromTheMenuBarLastsUntilTheOtherFullScreenEnds() {
        #expect(AlertPanelController.keepsRequest(true, fullScreen: false, appIsActive: true))
        #expect(AlertPanelController.keepsRequest(true, fullScreen: true, appIsActive: false))
        #expect(!AlertPanelController.keepsRequest(true, fullScreen: false, appIsActive: false))
        #expect(!AlertPanelController.keepsRequest(false, fullScreen: true, appIsActive: true))
    }
}
