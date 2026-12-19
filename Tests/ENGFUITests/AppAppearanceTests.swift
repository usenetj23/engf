import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite(.serialized) struct AppAppearanceTests {
    @Test func aWindowWithALookOfItsOwnTakesTheChosenOne() {
        let before = NSApplication.shared.appearance
        defer { NSApplication.shared.appearance = before }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 100, height: 100), styleMask: [.titled], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: .darkAqua)

        AppAppearance.apply(.light)
        #expect(NSApplication.shared.appearance?.name == .aqua)
        AppAppearance.adopt(window)
        #expect(window.appearance?.name == .aqua)

        AppAppearance.apply(.system)
        AppAppearance.adopt(window)
        #expect(NSApplication.shared.appearance == nil)
        #expect(window.appearance == nil)
    }

    @Test func aViewKeepsItsWindowAtTheChoiceAfterAChange() {
        let before = NSApplication.shared.appearance
        defer { NSApplication.shared.appearance = before }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 100, height: 100), styleMask: [.titled], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: .darkAqua)
        window.contentView = NSHostingView(rootView: Color.clear.followsAppAppearance())
        window.contentView?.layoutSubtreeIfNeeded()
        AppAppearance.apply(.light)
        #expect(window.appearance?.name == .aqua)
        AppAppearance.apply(.dark)
        #expect(window.appearance?.name == .darkAqua)
    }
}
