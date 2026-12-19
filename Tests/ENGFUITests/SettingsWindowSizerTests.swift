import AppKit
import SwiftUI
import Testing
@testable import ENGFUI

@MainActor
@Suite(.serialized) struct SettingsWindowSizerTests {
    let visible = CGRect(x: 0, y: 80, width: 1440, height: 820)

    @Test func growsDownFromTheTopEdge() {
        let frame = CGRect(x: 100, y: 300, width: 640, height: 500)
        let fitted = SettingsWindowSizer.fittedFrame(frame, shortfall: 120, visible: visible, minHeight: 420)
        #expect(fitted == CGRect(x: 100, y: 180, width: 640, height: 620))
    }

    @Test func shrinksToTheContentButNotBelowTheMinimum() {
        let frame = CGRect(x: 100, y: 200, width: 640, height: 640)
        #expect(SettingsWindowSizer.fittedFrame(frame, shortfall: -140, visible: visible, minHeight: 420).height == 500)
        let fitted = SettingsWindowSizer.fittedFrame(frame, shortfall: -400, visible: visible, minHeight: 420)
        #expect(fitted == CGRect(x: 100, y: 420, width: 640, height: 420))
    }

    @Test func staysInsideTheVisibleFrame() {
        let frame = CGRect(x: 100, y: 300, width: 640, height: 500)
        let fitted = SettingsWindowSizer.fittedFrame(frame, shortfall: 2000, visible: visible, minHeight: 420)
        #expect(fitted == CGRect(x: 100, y: 80, width: 640, height: 820))
        let low = CGRect(x: 100, y: 90, width: 640, height: 500)
        let moved = SettingsWindowSizer.fittedFrame(low, shortfall: 100, visible: visible, minHeight: 420)
        #expect(moved == CGRect(x: 100, y: 80, width: 640, height: 600))
    }

    @Test func leavesSmallDifferencesAndTheWidthAlone() {
        let frame = CGRect(x: 100, y: 300, width: 777, height: 500)
        #expect(SettingsWindowSizer.fittedFrame(frame, shortfall: 1.5, visible: visible, minHeight: 420) == frame)
        #expect(SettingsWindowSizer.fittedFrame(frame, shortfall: 50, visible: visible, minHeight: 420).width == 777)
    }

    @Test func shortfallCountsTheInsets() {
        let metrics = SettingsScrollMetrics(contentHeight: 700.4, containerHeight: 560, insets: 52)
        #expect(metrics.shortfall == 192)
    }

    @Test func fitsARealWindowOnceAndStaysStill() {
        _ = NSApplication.shared
        let sizer = SettingsWindowSizer()
        let window = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 640, height: 640),
                              styleMask: [.titled, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.contentView = NSHostingView(rootView: SpikePage(rows: 3).environment(sizer))
        sizer.attach(window)
        sizer.select(.general)
        spin(0.8)
        let fitted = window.frame
        #expect(fitted.height < 640)
        #expect(fitted.height >= SettingsWindowSizer.minHeight)
        spin(0.8)
        #expect(window.frame == fitted)

        sizer.select(.alerts)
        window.contentView = NSHostingView(rootView: SpikePage(rows: 30, tab: .alerts).environment(sizer))
        spin(0.8)
        #expect(window.frame.height > fitted.height)
        #expect(window.frame.height <= (window.screen ?? NSScreen.main)?.visibleFrame.height ?? .infinity)
    }

    @Test func sameTabWaitsAndRespectsTheUsersHeight() async throws {
        _ = NSApplication.shared
        let sizer = SettingsWindowSizer(settleDelay: .zero)
        let window = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 640, height: 600),
                              styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        sizer.attach(window)
        let start = window.frame.height
        sizer.select(.data)
        sizer.report(SettingsScrollMetrics(contentHeight: 400, containerHeight: 500, insets: 0), from: .data)
        let fitted = window.frame.height
        #expect(fitted == start - 100)

        sizer.report(SettingsScrollMetrics(contentHeight: 480, containerHeight: 400, insets: 0), from: .data)
        #expect(window.frame.height == fitted)
        await sizer.settled()
        #expect(window.frame.height == fitted + 80)

        window.setFrame(window.frame.insetBy(dx: 0, dy: 50), display: false)
        sizer.report(SettingsScrollMetrics(contentHeight: 600, containerHeight: 380, insets: 0), from: .data)
        await sizer.settled()
        #expect(window.frame.height == fitted + 80 - 100)

        sizer.report(SettingsScrollMetrics(contentHeight: 900, containerHeight: 380, insets: 0), from: .general)
        #expect(window.frame.height == fitted + 80 - 100)
    }

    @Test func aResizeDuringThePauseWins() async {
        _ = NSApplication.shared
        let sizer = SettingsWindowSizer(settleDelay: .milliseconds(50))
        let window = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 640, height: 600),
                              styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        sizer.attach(window)
        sizer.select(.data)
        sizer.report(SettingsScrollMetrics(contentHeight: 400, containerHeight: 500, insets: 0), from: .data)
        let fitted = window.frame.height
        sizer.report(SettingsScrollMetrics(contentHeight: 480, containerHeight: 400, insets: 0), from: .data)
        window.setFrame(window.frame.insetBy(dx: 0, dy: -20), display: false)
        let chosen = window.frame.height
        #expect(chosen == fitted + 40)
        await sizer.settled()
        #expect(window.frame.height == chosen)
    }

    @Test func fitsWhenTheWindowComesAfterTheReport() {
        _ = NSApplication.shared
        let sizer = SettingsWindowSizer()
        let window = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 640, height: 600),
                              styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        let start = window.frame.height
        sizer.select(.locations)
        sizer.report(SettingsScrollMetrics(contentHeight: 400, containerHeight: 500, insets: 0), from: .locations)
        sizer.attach(window)
        #expect(window.frame.height == start - 100)
    }

    @Test func aShortTabStopsAtTheContentMinimumAndStillGrows() async throws {
        _ = NSApplication.shared
        let sizer = SettingsWindowSizer(settleDelay: .zero)
        let window = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 640, height: 640),
                              styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.contentView = NSHostingView(rootView: SpikePage(rows: 1, tab: .locations).environment(sizer)
            .frame(minWidth: 560, minHeight: SettingsWindowSizer.minHeight))
        sizer.attach(window)
        sizer.select(.locations)
        spin(0.8)
        let chrome = window.frame.height - (window.contentView?.frame.height ?? 0)
        #expect(chrome > 0)
        #expect(abs(window.frame.height - (SettingsWindowSizer.minHeight + chrome)) < SettingsWindowSizer.tolerance)
        #expect(abs((window.contentView?.frame.height ?? 0) - SettingsWindowSizer.minHeight) < SettingsWindowSizer.tolerance)

        let short = window.frame.height
        window.contentView = NSHostingView(rootView: SpikePage(rows: 30, tab: .locations).environment(sizer)
            .frame(minWidth: 560, minHeight: SettingsWindowSizer.minHeight))
        spin(0.3)
        await sizer.settled()
        spin(0.3)
        #expect(window.frame.height > short + 100)
    }

    private func spin(_ seconds: TimeInterval) {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
    }
}

private struct SpikePage: View {
    var rows: Int
    var tab: SettingsTab = .general
    @State private var target: SettingsSearch.Entry?

    var body: some View {
        SettingsPage(tab: tab, target: $target) {
            Form {
                Section("Rows") {
                    ForEach(0..<rows, id: \.self) { Toggle("Row \($0)", isOn: .constant(true)) }
                }
            }
            .formStyle(.grouped)
        }
    }
}
