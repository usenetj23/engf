import Testing
@testable import ENGFUI

@MainActor
@Suite("Dock icon") struct DockIconTests {
    @Test(arguments: [false, true], [false, true])
    func theDockIconHidesOnlyWhenOffWithTheMenuBarIconAndNoWindow(dockIconOn: Bool, menuBarIconShown: Bool) {
        for hasOpenWindow in [false, true] {
            let shows = DockIconController.showsDockIcon(dockIconOn: dockIconOn, menuBarIconShown: menuBarIconShown, hasOpenWindow: hasOpenWindow)
            #expect(shows == (dockIconOn || !menuBarIconShown || hasOpenWindow))
        }
        #expect(!DockIconController.showsDockIcon(dockIconOn: false, menuBarIconShown: true, hasOpenWindow: false))
    }

    @Test func onlyOpenOrMinimizedRealWindowsCount() {
        #expect(DockIconController.keepsDockIcon(isPanel: false, isTitled: true, isVisible: true, isMiniaturized: false))
        #expect(DockIconController.keepsDockIcon(isPanel: false, isTitled: true, isVisible: false, isMiniaturized: true))
        #expect(!DockIconController.keepsDockIcon(isPanel: false, isTitled: true, isVisible: false, isMiniaturized: false))
        #expect(!DockIconController.keepsDockIcon(isPanel: true, isTitled: true, isVisible: true, isMiniaturized: false))
        #expect(DockIconController.keepsDockIcon(isPanel: true, isTitled: true, isVisible: false, isMiniaturized: true))
        #expect(!DockIconController.keepsDockIcon(isPanel: false, isTitled: false, isVisible: true, isMiniaturized: false))
    }
}
