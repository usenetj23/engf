import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct AppLimitsModelTests {
    private let app = AppIdentity(name: "Backup", bundleID: "com.example.backup", path: "/Applications/Backup.app/Contents/MacOS/Backup",
                                  signing: .developer("Example", team: "ABCDE12345"))

    private func model(now: Date) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.clock = { now }
        return m
    }

    @Test func reachingTheLimitBlocksTheApplicationInThePushedConfigurationUntilMidnight() throws {
        let now = Date()
        let m = try model(now: now)
        m.updateLimit(for: app) { $0.dailyBytes = 1_000 }
        m.ledger.record(app: app, at: now, bytesIn: 400)
        m.refreshDataLimits(now: now)
        #expect(m.engineConfiguration.dataLimited.isEmpty)
        #expect(m.dataLimitStatus(for: app)?.level == .ok)
        m.ledger.record(app: app, at: now, bytesOut: 700)
        m.refreshDataLimits(now: now)
        let config = m.engineConfiguration
        #expect(config.dataLimited.map(\.name) == ["Backup"])
        #expect(config.dataLimitUntil == DataLimits.nextMidnight(after: now))
        #expect(m.dataLimitStatus(for: app)?.level == .reached)
    }

    @Test func liftingTheLimitUnblocksForTodayAndRaisingItStopsTheBlock() throws {
        let now = Date()
        let m = try model(now: now)
        m.updateLimit(for: app) { $0.dailyBytes = 1_000 }
        m.ledger.record(app: app, at: now, bytesIn: 5_000)
        m.refreshDataLimits(now: now)
        #expect(m.engineConfiguration.dataLimited.count == 1)
        m.liftDataLimitToday(app)
        #expect(m.engineConfiguration.dataLimited.isEmpty)
        #expect(m.dataLimitStatus(for: app)?.level == .lifted)
        m.updateLimit(for: app) { $0.dailyBytes = 2_000; $0.liftedDay = nil }
        #expect(m.engineConfiguration.dataLimited.count == 1)
        m.updateLimit(for: app) { $0.dailyBytes = 10_000 }
        #expect(m.engineConfiguration.dataLimited.isEmpty)
    }

    @Test func aWarningAndTheLimitReachedEachRaiseOneDataUseFinding() throws {
        let now = Date()
        let m = try model(now: now)
        m.updateLimit(for: app) { $0.dailyBytes = 1_000 }
        m.refreshDataLimits(now: now)
        m.ledger.record(app: app, at: now, bytesIn: 850)
        m.refreshDataLimits(now: now)
        #expect(m.stickyAlerts.values.filter { $0.kind == .dataUse }.map(\.message).first?.contains("85 percent") == true)
        m.refreshDataLimits(now: now)
        m.ledger.record(app: app, at: now, bytesIn: 300)
        m.refreshDataLimits(now: now)
        let findings = m.stickyAlerts.values.filter { $0.kind == .dataUse }
        #expect(findings.count == 1 && findings[0].message.contains("blocked until midnight"))
    }

    @Test func removingEveryLimitRemovesTheEntryAndTheBlock() throws {
        let now = Date()
        let m = try model(now: now)
        m.updateLimit(for: app) { $0.dailyBytes = 1; $0.downBytesPerSecond = 5_000 }
        m.ledger.record(app: app, at: now, bytesIn: 10)
        m.refreshDataLimits(now: now)
        #expect(m.engineConfiguration.speedLimits.map(\.downBytesPerSecond) == [5_000])
        #expect(m.wantsRoutingProxy)
        m.updateLimit(for: app) { $0.dailyBytes = nil; $0.downBytesPerSecond = nil }
        #expect(m.settings.appLimits.isEmpty && m.engineConfiguration.dataLimited.isEmpty && m.engineConfiguration.speedLimits.isEmpty)
    }
}
