import AppKit
import Testing
@testable import ENGFUI

@MainActor
@Suite("Search Tab completion") struct SearchTabCompletionTests {
    private func key(_ code: UInt16, window: Int, modifiers: NSEvent.ModifierFlags = []) throws -> NSEvent {
        try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: modifiers, timestamp: 0, windowNumber: window,
                                      context: nil, characters: "\t", charactersIgnoringModifiers: "\t", isARepeat: false, keyCode: code))
    }

    @Test func onlyTabInTheSearchWindowCompletes() throws {
        #expect(SearchTabCompletion.completes(try key(48, window: 7), inWindow: 7))
        #expect(!SearchTabCompletion.completes(try key(48, window: 8), inWindow: 7))
        #expect(!SearchTabCompletion.completes(try key(48, window: 7), inWindow: nil))
        #expect(!SearchTabCompletion.completes(try key(48, window: 7, modifiers: .shift), inWindow: 7))
        #expect(!SearchTabCompletion.completes(try key(36, window: 7), inWindow: 7))
    }
}
