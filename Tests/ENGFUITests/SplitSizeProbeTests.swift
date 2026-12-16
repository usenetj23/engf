import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Split column sizes") @MainActor struct SplitSizeProbeTests {
    static let routes: [Route] = [.networkMonitor, .rules, .applications, .blocklists, .detections, .map, .trackers, .traffic]

    private static func minimumWidths(in view: NSView) -> [CGFloat] {
        var found: [CGFloat] = []
        if let split = view as? NSSplitView, let controller = split.delegate as? NSSplitViewController {
            for item in controller.splitViewItems where !item.isCollapsed {
                let column = item.viewController.view
                found.append(column.constraints.filter {
                    ($0.firstItem as? NSView) === column && $0.secondItem == nil && $0.firstAttribute == .width && $0.relation != .lessThanOrEqual
                }.map(\.constant).max() ?? 0)
            }
        }
        for sub in view.subviews { found += minimumWidths(in: sub) }
        return found
    }

    private static func spin(_ seconds: Double) {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end { RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.01)) }
    }

    private static func window(for model: AppModel) -> NSWindow {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: -4_000, y: 0, width: 1_100, height: 760),
                              styleMask: [.titled, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.contentView = NSHostingView(rootView: RootView().environment(model))
        window.orderBack(nil)
        return window
    }

    private static func check(_ model: AppModel, in window: NSWindow, route: Route) -> [CGFloat] {
        model.select(route)
        spin(0.4)
        let widths = minimumWidths(in: window.contentView?.superview ?? window.contentView!)
        let sidebar = widths.first ?? 0
        let inner = widths.dropFirst(2).reduce(0, +)
        #expect(sidebar + inner <= 1_100, "\(route.rawValue): columns need \(widths) in a 1100 point window")
        return widths
    }

    @Test func columnsFitTheSmallestWindow() async throws {
        guard ProcessInfo.processInfo.environment["CI"] == nil else { return }
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        await model.load()
        let window = Self.window(for: model)
        defer { window.orderOut(nil) }
        for route in Self.routes { _ = Self.check(model, in: window, route: route) }
    }

    @Test func selectionsKeepTheColumnMinimum() async throws {
        guard let db = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] else { return }
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        let window = Self.window(for: model)
        defer { window.orderOut(nil) }
        for route in Self.routes {
            let first = Self.check(model, in: window, route: route)
            for connection in model.connections.prefix(10) {
                model.selectedConnectionID = connection.id
                Self.spin(0.3)
                #expect(Self.minimumWidths(in: window.contentView!.superview!) == first, "\(route.rawValue): a selection changed a column minimum")
            }
            for rule in model.rules.prefix(10) {
                model.selectedRuleID = rule.id
                Self.spin(0.3)
                #expect(Self.minimumWidths(in: window.contentView!.superview!) == first, "\(route.rawValue): a rule selection changed a column minimum")
            }
            model.selectedConnectionID = nil
            model.selectedRuleID = nil
        }
    }
}
