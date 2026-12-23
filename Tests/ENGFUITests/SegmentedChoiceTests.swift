import AppKit
import Observation
import SwiftUI
import Testing
@testable import ENGFUI

@MainActor @Suite("Segmented choice") struct SegmentedChoiceTests {
    @Observable final class Stored {
        var value = "deny"
        var isLocked = true
        func set(_ new: String) { if !isLocked { value = new } }
    }

    struct Host: View {
        let stored: Stored
        var body: some View {
            SegmentedChoice(title: "Action", selection: Binding { stored.value } set: { stored.set($0) },
                            options: [("allow", "Allow"), ("deny", "Deny"), ("ask", "Ask")])
        }
    }

    private func control(in view: NSView) -> NSSegmentedControl? {
        if let found = view as? NSSegmentedControl { return found }
        return view.subviews.lazy.compactMap { control(in: $0) }.first
    }

    private func choose(_ segment: Int, in view: NSView) async throws {
        let segments = try #require(control(in: view))
        segments.selectedSegment = segment
        #expect(segments.sendAction(segments.action, to: segments.target))
        for _ in 0..<20 { view.layoutSubtreeIfNeeded(); try await Task.sleep(for: .milliseconds(10)) }
    }

    @Test func aRefusedChoiceShowsTheStoredValueAgain() async throws {
        let stored = Stored(), view = NSHostingView(rootView: Host(stored: stored))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 80), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = view
        view.layoutSubtreeIfNeeded()
        #expect(control(in: view)?.selectedSegment == 1)
        try await choose(0, in: view)
        #expect(stored.value == "deny" && control(in: view)?.selectedSegment == 1)
        try await choose(2, in: view)
        #expect(stored.value == "deny" && control(in: view)?.selectedSegment == 1)
        stored.isLocked = false
        try await choose(0, in: view)
        #expect(stored.value == "allow" && control(in: view)?.selectedSegment == 0)
        window.close()
    }
}
