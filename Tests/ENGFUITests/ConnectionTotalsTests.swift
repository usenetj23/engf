import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Connection totals") @MainActor struct ConnectionTotalsTests {
    @MainActor private struct Sum: @MainActor Equatable { var flows = 0, total = 0, denied = 0, sent: UInt64 = 0, received: UInt64 = 0, last = Date.distantPast, isLive = false, verdict = RuleBadge.Kind.allowed }

    private func expected(_ m: AppModel) -> [String: Sum] {
        Dictionary(grouping: m.connections, by: \.app.id).mapValues { cs in
            Sum(flows: cs.count, total: cs.reduce(0) { $0 + $1.connectionCount }, denied: cs.filter(\.isDenied).reduce(0) { $0 + $1.connectionCount },
                sent: cs.reduce(0) { $0 + $1.bytesSent }, received: cs.reduce(0) { $0 + $1.bytesReceived }, last: cs.map(\.lastSeen).max() ?? .distantPast,
                isLive: cs.contains(where: \.isLive), verdict: RuleBadge.Kind(denied: cs.count(where: \.isDenied), of: cs.count))
        }
    }

    private func found(_ m: AppModel) -> [String: Sum] {
        Dictionary(uniqueKeysWithValues: m.applications().map {
            ($0.app.id, Sum(flows: $0.flowCount, total: $0.totalConnections, denied: $0.deniedCount, sent: $0.bytesSent, received: $0.bytesReceived,
                            last: $0.lastSeen ?? .distantPast, isLive: $0.isLive, verdict: $0.verdict))
        })
    }

    @Test("follow new, changed, ended and removed connections")
    func follow() throws {
        let m = T.model()
        #expect(found(m) == expected(m) && m.applications().count == 2)

        for i in 0..<60 {
            m.handle(.opened(T.flow(i % 3 == 0 ? T.slack : T.browser, host: "h\(i % 9).example", ip: "198.51.100.\(i)", action: i % 4 == 0 ? .deny : .allow, count: 1 + i % 5, ago: Double(i))))
        }
        m.refreshConnections()
        #expect(found(m) == expected(m))

        let c = try #require(m.connections.first { $0.app.id == T.slack.id })
        m.handle(.traffic(id: c.id, bytesSent: 900, bytesReceived: 12_345, at: Date()))
        m.refreshConnections()
        #expect(m.isTotalled && found(m) == expected(m))

        for (i, rule) in [UUID(), UUID()].enumerated() {
            for n in 0...i {
                var flow = T.flow(T.slack, host: "rule\(i)\(n).example", ip: "198.51.100.\(90 + i * 4 + n)", action: .allow, count: 3 + n)
                flow.verdict = Verdict(action: .allow, source: .rule(rule), reason: "test")
                m.handle(.opened(flow))
            }
        }
        m.refreshConnections()
        let byRule = Dictionary(grouping: m.connections.filter { $0.verdict.matchedRuleID != nil }) { $0.verdict.matchedRuleID! }
        let sums = m.ruleTrafficSummary()
        #expect(sums.count == byRule.count && sums.count >= 2)
        for (id, cs) in byRule {
            #expect(sums[id]?.flows == cs.count && sums[id]?.connections == cs.reduce(0) { $0 + $1.connectionCount }
                && sums[id]?.received == cs.reduce(0) { $0 + $1.bytesReceived } && sums[id]?.lastSeen == cs.map(\.lastSeen).max())
        }

        m.clearHistory()
        #expect(m.applications().isEmpty)
        m.handle(.opened(T.flow(T.browser, host: "again.example", ip: "198.51.100.9")))
        m.refreshConnections()
        #expect(found(m) == expected(m) && m.applications().count == 1)
    }

    @Test("the automatic application groups count what the connections hold, each application once and as last seen")
    func automaticGroups() {
        func app(_ name: String, _ kind: CodeSigning.Kind) -> AppIdentity {
            AppIdentity(name: name, path: "/usr/local/bin/\(name)", signing: CodeSigning(kind: kind))
        }
        func counted(_ m: AppModel) -> [AutomaticAppGroup: Int] {
            let apps = Dictionary(m.connections.map { ($0.app.id, $0.app) }, uniquingKeysWith: { first, _ in first }).values
            return Dictionary(uniqueKeysWithValues: AutomaticAppGroup.allCases.map { group in (group, apps.filter(group.contains).count) }).filter { $0.value > 0 }
        }
        let m = T.model()
        m.refreshConnections()
        #expect(m.automaticAppGroupCounts.isEmpty && counted(m).isEmpty)

        for i in 0..<30 {
            m.handle(.opened(T.flow(app("tool\(i % 5)", i % 5 < 3 ? .unsigned : .adHoc), host: "h\(i).example", ip: "198.51.100.\(i)", ago: Double(100 + i))))
        }
        m.refreshConnections()
        #expect(m.automaticAppGroupCounts == [.unsigned: 3, .adHoc: 2] && counted(m) == m.automaticAppGroupCounts)

        m.handle(.opened(T.flow(app("tool0", .adHoc), host: "new.example", ip: "198.51.100.99", ago: 1)))
        m.refreshConnections()
        #expect(m.automaticAppGroupCounts == [.unsigned: 2, .adHoc: 3] && counted(m) == m.automaticAppGroupCounts)
        m.removeFromHistory(m.connections.filter { $0.app.name == "tool0" })
        #expect(m.automaticAppGroupCounts == [.unsigned: 2, .adHoc: 2] && counted(m) == m.automaticAppGroupCounts)
        m.clearHistory()
        #expect(m.automaticAppGroupCounts.isEmpty)
    }

    @Test("the tracker report equals one made from the connections")
    func trackers() throws {
        let m = AppModel.preview
        m.trackerCatalog = TrackerModelTests.catalog
        let domains = m.trackerCatalog.blocklistEntries.prefix(40).map { $0.value.replacingOccurrences(of: "*.", with: "x.") }
        for (i, host) in (domains + ["plain.example", "other.example"]).enumerated() {
            for (app, ago) in [(T.slack, 60.0), (T.browser, i % 2 == 0 ? 30 : 90_000 * 2)] {
                m.handle(.opened(T.flow(app, host: i % 5 == 0 ? host.uppercased() : host, ip: "203.0.113.\(i)", action: i % 3 == 0 ? .deny : .allow, count: 1 + i, ago: ago)))
            }
        }
        m.refreshConnections()
        for range in TrackerReportRange.allCases {
            let since = range.duration.map { Date().addingTimeInterval(-$0) } ?? .distantPast
            var expected: [String: [Int]] = [:]
            for c in m.connections where c.lastSeen >= since && c.direction == .outgoing {
                guard let host = c.endpoint.host, m.trackerCatalog.match(host: host) != nil else { continue }
                let key = "\(c.app.id) \(DomainName.normalize(host))"
                let old = expected[key] ?? [0, 0]
                expected[key] = c.isDenied ? [old[0], old[1] + c.connectionCount] : [old[0] + c.connectionCount, old[1]]
            }
            let report = m.trackerReport(range: range)
            let found = Dictionary(uniqueKeysWithValues: report.apps.flatMap { app in app.contacts.map { ("\(app.id) \($0.host)", [$0.allowed, $0.blocked]) } })
            #expect(found == expected && !found.isEmpty, "\(range)")
        }
    }

    @Test func real() async throws {
        guard let db = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] else { return }
        let m = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await m.load()
        func time(_ name: String, _ work: () -> Void) {
            let start = ContinuousClock.now
            work()
            print(String(format: "TOTALS %@ %.2f ms", name, (ContinuousClock.now - start) / .milliseconds(1)))
        }
        time("fill \(m.connections.count)") { _ = m.connectionTotals }
        _ = m.applications()
        time("applications") { _ = m.applications() }
        time("added up in Swift") { _ = expected(m) }
        #expect(found(m) == expected(m))
        m.trackerCatalog = TrackerModelTests.catalog
        _ = m.makeTrackerReport(range: .all, now: Date())
        time("tracker report") { _ = m.makeTrackerReport(range: .all, now: Date()) }
    }
}
