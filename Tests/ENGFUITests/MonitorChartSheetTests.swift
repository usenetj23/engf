import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Enlarged monitor chart") @MainActor struct MonitorChartSheetTests {
    private func all<V: NSView>(_ type: V.Type, in view: NSView) -> [V] { ((view as? V).map { [$0] } ?? []) + view.subviews.flatMap { all(type, in: $0) } }
    private func settle() { for _ in 0..<20 { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) } }

    private struct Host: View {
        let vm: MonitorViewModel
        @State var isShown = true
        var body: some View { Color.clear.frame(width: 1_300, height: 850).sheet(isPresented: $isShown) { MonitorChartSheet(vm: vm, onSelect: { _, _ in }) } }
    }

    @Test("opens wide, its table needs no sideways scrolling, and a click beside it closes it")
    func sheet() throws {
        _ = NSApplication.shared
        let model = try FirstRenderPerformanceTests.fixture()
        let vm = MonitorViewModel()
        vm.start(model: model)
        defer { vm.stop() }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1_300, height: 850), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: Host(vm: vm).environment(model))
        window.orderFront(nil)
        defer { window.orderOut(nil) }
        settle()

        let sheet = try #require(window.attachedSheet)
        let content = try #require(sheet.contentView)
        #expect(sheet.frame.width >= 1_000)
        if let table = all(NSTableView.self, in: content).first, let clip = table.enclosingScrollView?.contentView {
            #expect(table.frame.width <= clip.bounds.width)
        }
        let reader = try #require(all(OutsideClickView.self, in: content).first)
        #expect(reader.isOutside(window))
        #expect(!reader.isOutside(sheet))
        #expect(!reader.isOutside(nil))

        reader.action()
        settle()
        #expect(window.attachedSheet == nil)
    }

    @Test("the legend's table fits the narrowest sheet")
    func narrow() throws {
        _ = NSApplication.shared
        let stats = SeriesStats(bytes: [1, 2, 3], seconds: [1, 1, 1])
        let rows = (0..<3).map { MonitorChartLegend.Row(id: "\($0)", title: "Series \($0)", ink: .unsplit, stats: stats) }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 712, height: 200), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: MonitorChartLegend(rows: rows, hidden: .constant([])))
        window.orderFront(nil)
        defer { window.orderOut(nil) }
        settle()
        let table = try #require(all(NSTableView.self, in: try contentView(window)).first)
        let clip = try #require(table.enclosingScrollView).contentView
        #expect(table.frame.width <= clip.bounds.width)
        #expect(table.numberOfColumns == 6)
    }

    private func contentView(_ window: NSWindow) throws -> NSView { try #require(window.contentView) }
}
