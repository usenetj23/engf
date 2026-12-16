import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Inspector layout", .serialized) @MainActor struct InspectorLayoutTests {
    static let routes: [Route] = [.networkMonitor, .rules, .applications, .blocklists, .trackers, .map, .detections, .incidents, .localServices, .logs]

    @Test func onlyMacOS27Point0GetsItsOwnSplit() {
        let version = { OperatingSystemVersion(majorVersion: $0, minorVersion: $1, patchVersion: $2) }
        #expect(InspectorLayout.needsOwnSplit(version(27, 0, 0)))
        #expect(InspectorLayout.needsOwnSplit(version(27, 0, 1)))
        #expect(!InspectorLayout.needsOwnSplit(version(27, 1, 0)))
        #expect(!InspectorLayout.needsOwnSplit(version(26, 0, 1)))
        #expect(!InspectorLayout.needsOwnSplit(version(28, 0, 0)))
    }

    final class CountingWindow: NSWindow {
        var passes = 0
        override func updateConstraintsIfNeeded() { passes += 1; super.updateConstraintsIfNeeded() }
    }

    static func spin(_ seconds: Double) {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end { autoreleasepool { _ = RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.01)) } }
    }

    static func innerSplit(_ view: NSView) -> [CGFloat] {
        for sub in view.subviews { let found = innerSplit(sub); if !found.isEmpty { return found } }
        guard let split = view as? NSSplitView, split.isVertical, split.arrangedSubviews.count == 2 else { return [] }
        return split.arrangedSubviews.map(\.frame.width)
    }

    static func window(_ model: AppModel) -> CountingWindow {
        _ = NSApplication.shared
        let window = CountingWindow(contentRect: NSRect(x: -4_000, y: 0, width: 1_100, height: 752),
                                    styleMask: [.titled, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: RootView().environment(model))
        window.orderBack(nil)
        return window
    }

    @Test(arguments: [false, true]) func everyScreenFitsTheSmallestWindow(ownSplit: Bool) async throws {
        guard ProcessInfo.processInfo.environment["CI"] == nil else { return }
        let before = InspectorLayout.usesOwnSplit
        InspectorLayout.usesOwnSplit = ownSplit
        defer { InspectorLayout.usesOwnSplit = before }
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        await model.load()
        let window = Self.window(model)
        defer { window.orderOut(nil) }
        for route in Self.routes {
            window.passes = 0
            model.select(route)
            Self.spin(0.5)
            #expect(window.frame.width == 1_100, "\(route.rawValue) widened the window")
            #expect(window.passes < 200, "\(route.rawValue): \(window.passes) constraint passes in half a second")
        }
        model.select(.networkMonitor)
        Self.spin(0.5)
        let columns = Self.innerSplit(window.contentView!)
        #expect(columns.count == 2)
        #expect(columns.last.map { (280...380).contains($0) } == true, "inspector \(columns)")
    }

    @Test(arguments: [false, true]) func soak(ownSplit: Bool) async throws {
        let env = ProcessInfo.processInfo.environment
        guard let db = env["ENGF_SNAPSHOT_DB"], let rounds = env["ENGF_SOAK_ROUNDS"].flatMap(Int.init) else { return }
        if let only = env["ENGF_SOAK_LAYOUT"], (only == "own") != ownSplit { return }
        let before = InspectorLayout.usesOwnSplit
        InspectorLayout.usesOwnSplit = ownSplit
        let key = "engf.monitor.showInspector", shown = UserDefaults.standard.object(forKey: key)
        defer { InspectorLayout.usesOwnSplit = before; UserDefaults.standard.set(shown, forKey: key) }
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        let window = Self.window(model)
        defer { window.orderOut(nil) }
        var settled = 0.0
        for round in 0..<rounds {
            let cpu = Self.cpuSeconds
            for route in Self.routes {
                model.select(route)
                Self.spin(0.15)
                model.selectedConnectionID = model.connections.randomElement()?.id
                model.selectedRuleID = model.rules.randomElement()?.id
                Self.spin(0.1)
            }
            model.select(.networkMonitor)
            for on in [false, true] { UserDefaults.standard.set(on, forKey: key); Self.spin(0.15) }
            let memory = Self.footprintMB
            if round == rounds / 2 { settled = memory }
            if round % 5 == 0 || round == rounds - 1 {
                print("SOAK own=\(ownSplit) round=\(round) memory=\(Int(memory))MB cpu=\(String(format: "%.2f", Self.cpuSeconds - cpu))s passes=\(window.passes)")
            }
            window.passes = 0
        }
        if let seconds = env["ENGF_SOAK_HOLD"].flatMap(Double.init) { print("SOAK holding \(getpid())"); fflush(stdout); Self.spin(seconds) }
        print("SOAK own=\(ownSplit) growth in the second half: \(Int(Self.footprintMB - settled))MB")
    }

    static var footprintMB: Double {
        var info = task_vm_info_data_t(), count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        _ = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) } }
        return Double(info.phys_footprint) / 1_048_576
    }

    static var cpuSeconds: Double {
        var usage = rusage()
        getrusage(RUSAGE_SELF, &usage)
        return Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1_000_000
    }
}
