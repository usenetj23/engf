import Testing
import AppKit
@testable import ENGFUI

@MainActor
@Suite("Error presenter")
struct ErrorPresenterTests {
    @Test func sheetsOnlyOntoWindowsTheUserWorksIn() {
        #expect(ErrorPresenter.hosts(isVisible: true, isTitled: true, isPanel: false, isSheet: false, level: .normal))
        #expect(ErrorPresenter.hosts(isVisible: true, isTitled: true, isPanel: false, isSheet: false, level: .floating))
        #expect(!ErrorPresenter.hosts(isVisible: true, isTitled: true, isPanel: true, isSheet: false, level: .floating))
        #expect(!ErrorPresenter.hosts(isVisible: true, isTitled: false, isPanel: false, isSheet: false, level: .statusBar))
        #expect(!ErrorPresenter.hosts(isVisible: true, isTitled: true, isPanel: false, isSheet: false, level: .statusBar))
        #expect(!ErrorPresenter.hosts(isVisible: false, isTitled: true, isPanel: false, isSheet: false, level: .normal))
        #expect(!ErrorPresenter.hosts(isVisible: true, isTitled: true, isPanel: false, isSheet: true, level: .normal))
    }

}
