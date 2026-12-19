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
        #expect(AlertPanelPolicy.holds(fullScreen: true, anyDisplayFree: false, askedFor: false))
        #expect(!AlertPanelPolicy.holds(fullScreen: true, anyDisplayFree: false, askedFor: true))
        #expect(!AlertPanelPolicy.holds(fullScreen: false, anyDisplayFree: true, askedFor: false))
    }

    @Test func aGameOnOneDisplayLeavesTheOthersForTheAlert() {
        let game = [(bounds: displays[1], layer: 0)]
        #expect(FullScreen.covered(options: [.hideDock, .hideMenuBar], windows: game, displays: displays, menuBarLayer: menuBar) == [displays[1]])
        #expect(!AlertPanelPolicy.holds(fullScreen: true, anyDisplayFree: true, askedFor: false))
    }

    @Test func fullScreenWithoutAFillingWindowCoversEveryDisplay() {
        let small = [(bounds: CGRect(x: 0, y: 0, width: 800, height: 600), layer: 0)]
        #expect(FullScreen.covered(options: [.fullScreen], windows: small, displays: displays, menuBarLayer: menuBar) == displays)
    }

    @Test func noFullScreenCoversNothing() {
        let zoomed = [(bounds: displays[0], layer: 0)]
        #expect(FullScreen.covered(options: [.autoHideDock, .autoHideMenuBar], windows: zoomed, displays: displays, menuBarLayer: menuBar).isEmpty)
    }

    @Test func aDisplayWhoseDesktopIsOrderedOutShowsAFullScreenSpace() {
        let desktops = [(bounds: displays[0], isOnScreen: true), (bounds: displays[1], isOnScreen: false)]
        #expect(FullScreen.showingFullScreenSpace(desktops: desktops, displays: displays) == [displays[1]])
    }

    @Test func everyDesktopOnScreenMeansNoFullScreenSpace() {
        let desktops = displays.map { (bounds: $0, isOnScreen: true) }
        #expect(FullScreen.showingFullScreenSpace(desktops: desktops, displays: displays).isEmpty)
    }

    @Test func withoutADesktopWindowNothingIsKnown() {
        #expect(FullScreen.showingFullScreenSpace(desktops: [], displays: displays).isEmpty)
        let onlyFirst = [(bounds: displays[0], isOnScreen: true)]
        #expect(FullScreen.showingFullScreenSpace(desktops: onlyFirst, displays: displays).isEmpty)
    }

    @Test func aPanelOnTheGamesDisplayMoves() {
        let frames = displays.map { NSRect(x: $0.minX, y: 0, width: $0.width, height: $0.height) }
        #expect(AlertPanelPolicy.isOnOpenScreen(NSRect(x: 100, y: 100, width: 400, height: 300), [frames[0]]))
        #expect(!AlertPanelPolicy.isOnOpenScreen(NSRect(x: 2000, y: 100, width: 400, height: 300), [frames[0]]))
    }

    @Test func aRequestFromTheMenuBarLastsUntilTheOtherFullScreenEnds() {
        #expect(AlertPanelPolicy.keepsRequest(true, fullScreen: false, appIsActive: true))
        #expect(AlertPanelPolicy.keepsRequest(true, fullScreen: true, appIsActive: false))
        #expect(!AlertPanelPolicy.keepsRequest(true, fullScreen: false, appIsActive: false))
        #expect(!AlertPanelPolicy.keepsRequest(false, fullScreen: true, appIsActive: true))
    }

    @Test func goingBackToTheGameEndsTheRequest() {
        #expect(!AlertPanelPolicy.keepsRequest(true, afterActivating: false))
        #expect(AlertPanelPolicy.keepsRequest(true, afterActivating: true))
        #expect(!AlertPanelPolicy.keepsRequest(false, afterActivating: true))
    }
}
