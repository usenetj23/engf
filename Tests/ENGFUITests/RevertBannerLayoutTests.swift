import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Revert banner layout", .serialized) struct RevertBannerLayoutTests {
    static let routes: [Route] = [.applications, .rules, .networkMonitor, .traffic]

    @Test func bannerTakesItsOwnRow() async throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        await model.load()
        model.settings.hasCompletedOnboarding = true
        model.appleServicesOfferPending = false
        model.trackerListOfferPending = false
        model.revertWindow = RevertWindow(deadline: Date().addingTimeInterval(600), kinds: [.silentDeny])
        NSApplication.shared.setActivationPolicy(.accessory)
        let host = NSHostingController(rootView: RootView().environment(model).environment(\.locale, Locale(identifier: "en_US"))
            .environment(\.controlActiveState, .key).environment(\.appearsActive, true))
        host.sceneBridgingOptions = .all
        let window = KeyWindow(contentViewController: host)
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
        window.toolbarStyle = .unified
        window.isReleasedWhenClosed = false
        window.setContentSize(CGSize(width: 1_280, height: 1_100))
        window.orderFrontRegardless()
        NotificationCenter.default.post(name: NSWindow.didBecomeKeyNotification, object: window)
        NotificationCenter.default.post(name: NSWindow.didBecomeMainNotification, object: window)
        defer { window.close() }
        try await Self.wait(4)
        for route in Self.routes {
            model.select(route)
            try await Self.wait(2)
            let url = URL(fileURLWithPath: dir).appendingPathComponent("revert-banner-\(route.rawValue).png")
            let capture = Process()
            capture.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
            capture.arguments = ["-x", "-l", String(window.windowNumber), url.path]
            try capture.run()
            capture.waitUntilExit()
            #expect(capture.terminationStatus == 0)
            let below = window.contentLayoutRect.maxY - 30
            let splits = Self.inspectorSplits(window.contentView!)
            #expect(!splits.isEmpty || ![.applications, .rules, .networkMonitor].contains(route), "\(route.rawValue): no inspector split")
            for split in splits {
                let top = split.convert(split.bounds, to: nil).maxY
                #expect(top <= below, "\(route.rawValue): the screen starts at \(top), under the banner (\(below))")
            }
        }
    }

    static func inspectorSplits(_ view: NSView, inSplit: Bool = false) -> [NSSplitView] {
        let split = (view as? NSSplitView).flatMap { $0.isVertical ? $0 : nil }
        let inner = view.subviews.flatMap { inspectorSplits($0, inSplit: inSplit || split != nil) }
        guard let split, inSplit, split.arrangedSubviews.count == 2 else { return inner }
        return inner + [split]
    }

    static func wait(_ seconds: Double) async throws {
        for _ in 0..<Int(seconds * 25) {
            try await Task.sleep(for: .milliseconds(40))
            pumpRunLoop()
        }
    }

    private static func pumpRunLoop() { RunLoop.current.run(until: Date().addingTimeInterval(0.01)) }
}

private final class KeyWindow: NSWindow {
    override func constrainFrameRect(_ frameRect: NSRect, to screen: NSScreen?) -> NSRect { frameRect }
    override var isKeyWindow: Bool { true }
    override var isMainWindow: Bool { true }
}
