import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("First render performance") struct FirstRenderPerformanceTests {
    static let ruleCount = 1_200
    static let connectionCount = 20_000
    static let appCount = 60

    static func fixture() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        let apps = (0..<appCount).map { i in
            AppIdentity(name: "App \(i)", bundleID: "com.example.app\(i)", path: "/Applications/App\(i).app/Contents/MacOS/App\(i)",
                        signing: i % 3 == 0 ? .apple : .developer("Example \(i)", team: "TEAM\(i)"))
        }
        var groups = [m.defaultGroup!]
        for g in 1..<6 {
            let group = RuleGroup(name: "Group \(g)", color: .blue, sortOrder: g)
            groups.append(group)
            m.groups.append(group)
        }
        m.rules = (0..<ruleCount).map { i in
            let app = apps[i % appCount]
            return Rule(action: i % 4 == 0 ? .deny : .allow,
                        condition: RuleCondition(app: .app(AppRef(name: app.name, bundleID: app.bundleID)),
                                                 server: .domain("host\(i).example.com"), port: i % 5 == 0 ? .range(8000, 8100) : .any),
                        groupID: groups[i % groups.count].id)
        }
        let now = Date()
        var flows: [String: Connection] = [:]
        for i in 0..<connectionCount {
            let age = TimeInterval(i % 80_000)
            var c = T.flow(apps[i % appCount], host: "h\(i % 3000).site\(i % 400).example", ip: "198.51.\(i / 250 % 250).\(i % 250 + 1)",
                           cc: ["US", "DE", "IE", "FR", "PL"][i % 5], country: "Country", city: "City \(i % 50)", port: i % 7 == 0 ? 80 : 443,
                           action: i % 9 == 0 ? .deny : .allow, count: 1 + i % 4, sent: UInt64(i), recv: UInt64(i * 3), ago: age)
            c.firstSeen = now.addingTimeInterval(-age - 30)
            flows[c.id] = c
        }
        m.flows = flows
        m.rebuildConnections()
        m.monitorRange = .h24
        return m
    }

    static func threadCPUMilliseconds() -> Double {
        var ts = timespec()
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts)
        return Double(ts.tv_sec) * 1000 + Double(ts.tv_nsec) / 1e6
    }

    static func firstRender<V: View>(_ make: () -> V, size: CGSize = CGSize(width: 1280, height: 760), runs: Int = 3) -> (best: Double, runs: [Double]) {
        _ = NSApplication.shared
        var times: [Double] = []
        for _ in 0..<runs {
            let cpuStart = threadCPUMilliseconds()
            let host = NSHostingView(rootView: make().frame(width: size.width, height: size.height))
            host.frame = NSRect(origin: .zero, size: size)
            let window = NSWindow(contentRect: host.frame, styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
            window.contentView = host
            window.layoutIfNeeded()
            for _ in 0..<8 { RunLoop.current.run(until: Date().addingTimeInterval(0.04)); host.layoutSubtreeIfNeeded() }
            times.append(threadCPUMilliseconds() - cpuStart)
            window.contentView = nil
            RunLoop.current.run(until: Date().addingTimeInterval(0.05))
        }
        return (times.min() ?? 0, times)
    }

    @Test func rulesAndMonitorFirstRender() throws {
        guard ProcessInfo.processInfo.environment["ENGF_PERF_TESTS"] == "1" else { return }
        let empty = AppModel.preview
        let base = Self.firstRender { RulesScreen().environment(empty) }
        print(String(format: "PERF rules empty model: best %.0f ms", base.best))
        let baseMonitor = Self.firstRender { NetworkMonitorScreen().environment(empty) }
        print(String(format: "PERF monitor empty model: best %.0f ms", baseMonitor.best))
        let m = try Self.fixture()
        let rules = Self.firstRender { RulesScreen().environment(m) }
        print(String(format: "PERF rules first render: best %.0f ms, runs %@", rules.best, rules.runs.map { String(format: "%.0f", $0) }.joined(separator: " ")))
        let t0 = Self.threadCPUMilliseconds()
        _ = m.monitorSummary
        let t1 = Self.threadCPUMilliseconds()
        _ = m.monitorSummary
        print(String(format: "PERF monitorSummary warm %.0f ms", Self.threadCPUMilliseconds() - t1))
        let vm = MonitorViewModel()
        vm.start(model: m)
        let t2 = Self.threadCPUMilliseconds()
        vm.stop()
        print(String(format: "PERF monitorSummary %.0f ms, first list build %.0f ms (%d rows)", t1 - t0, t2 - t1 - 0, vm.connectionRows.count))
        let monitor = Self.firstRender { NetworkMonitorScreen().environment(m) }
        print(String(format: "PERF monitor first render: best %.0f ms, runs %@", monitor.best, monitor.runs.map { String(format: "%.0f", $0) }.joined(separator: " ")))
    }

    @Test func monitorRebuildCost() throws {
        guard ProcessInfo.processInfo.environment["ENGF_PERF_TESTS"] == "1" else { return }
        let m = try Self.fixture()
        let vm = MonitorViewModel()
        vm.start(model: m)
        func timed(_ body: () -> Void) -> Double {
            let t = Self.threadCPUMilliseconds(); body(); return Self.threadCPUMilliseconds() - t
        }
        let ids = Array(m.flows.keys.prefix(100))
        var results: [Bool: (still: [Double], busy: [Double])] = [false: ([], []), true: ([], [])]
        for round in 0..<8 {
            for diffs in [false, true] {
                vm.diffsSnapshots = diffs
                vm.refresh()
                results[diffs]!.still.append(timed { vm.refresh() })
                results[diffs]!.busy.append(timed {
                    for id in ids { m.flows[id]?.bytesReceived += UInt64(round + 1) }
                    m.rebuildConnections()
                    vm.refresh()
                })
            }
        }
        vm.stop()
        for diffs in [false, true] {
            let r = results[diffs]!
            print(String(format: "PERF monitor rebuild, diffing %@: nothing changed %.0f ms, 100 changed %.0f ms (best of 8, %d rows)",
                         diffs ? "on " : "off", r.still.min() ?? 0, r.busy.min() ?? 0, vm.connectionRows.count))
        }
    }
}
