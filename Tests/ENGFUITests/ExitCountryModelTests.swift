import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Exit country model", .serialized) struct ExitCountryModelTests {
    private final class Calls: @unchecked Sendable {
        private let lock = NSLock()
        private var items: [String?] = []
        var count: Int { lock.withLock { items.count } }
        func add(_ interface: String?) { lock.withLock { items.append(interface) } }
    }

    private func model(calls: Calls, answer: String = "8.8.8.8") -> AppModel {
        let m = AppModel.preview
        m.exitLookup = ExitLookup { _, _, interface in calls.add(interface); return answer }
        return m
    }

    private func guardedRule(_ m: AppModel, enabled: Bool = true) -> Rule {
        var rule = Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: "client", path: "/opt/client", identifyBy: .path))),
                        groupID: m.defaultGroup!.id)
        rule.exitCountry = ExitCountryRule(countries: ["CH"])
        rule.isEnabled = enabled
        return m.addRule(rule)!
    }

    private func context(_ key: String) -> NetworkContext {
        var c = NetworkContext()
        c.pathKey = key
        return c
    }

    @Test func noLookupIsMadeWhileNoRuleUsesTheCondition() async {
        let calls = Calls()
        let m = model(calls: calls)
        m.networkChanged(context("up:en0"))
        m.exitRefreshCheck()
        _ = await m.exitLookupTask?.value
        #expect(calls.count == 0 && m.exitReadings.isEmpty && !m.usesExitCountry)
        _ = guardedRule(m, enabled: false)
        m.networkChanged(context("up:en0,utun4"))
        #expect(calls.count == 0 && !m.usesExitCountry)
    }

    @Test func aRuleThatUsesItStartsTheLookupAndTheCountryReachesTheConfiguration() async {
        let calls = Calls()
        let m = model(calls: calls)
        m.networkChanged(context("up:en0"))
        _ = guardedRule(m)
        _ = await m.exitLookupTask?.value
        #expect(calls.count == 1)
        #expect(m.exitReading?.address == "8.8.8.8")
        #expect(m.engineConfiguration.exitReadAt != nil)
        #expect(m.exitStatusText == "Unknown country")
    }

    private final class ExitBackend: FilterBackend, @unchecked Sendable {
        let id = "exit"
        let statusStream = AsyncStream.makeStream(of: FilterStatus.self).stream
        let connectionEvents = AsyncStream.makeStream(of: ConnectionEvent.self).stream
        let trafficSamples = AsyncStream.makeStream(of: TrafficSampleEvent.self).stream
        let pendingAlerts = AsyncStream.makeStream(of: PendingAlert.self).stream
        private let lock = NSLock()
        private var reads: [Date] = []
        var readAts: [Date] { lock.withLock { reads } }
        func start() async {}
        func stop() async {}
        func apply(configuration: FilterConfiguration) async {
            if let at = configuration.exitReadAt { lock.withLock { reads.append(at) } }
        }
        func setEnabled(_ enabled: Bool) async {}
        func resolve(alert: PendingAlert, decision: AlertDecision) async {}
    }

    @Test func theReadingIsStampedWhenItCameAndAnUnchangedCountryStillReachesTheFilter() async throws {
        let backend = ExitBackend()
        let m = AppModel(store: try Store(location: .memory), backend: backend, evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        let asked = Date()
        m.exitLookup = ExitLookup { _, _, _ in try await Task.sleep(for: .milliseconds(50)); return "8.8.8.8" }
        m.networkChanged(context("up:en0"))
        _ = guardedRule(m)
        _ = await m.exitLookupTask?.value
        let first = try #require(m.exitReading?.at)
        #expect(first.timeIntervalSince(asked) >= 0.05)
        m.exitRefreshCheck(now: Date().addingTimeInterval(ExitRefreshPlanner.interval + 1))
        _ = await m.exitLookupTask?.value
        for _ in 0..<50 where !backend.readAts.contains(where: { $0 > first }) { try await Task.sleep(for: .milliseconds(20)) }
        #expect(backend.readAts.contains { $0 > first }, "the same country is sent again with its newer time")
    }

    @Test func aNetworkChangeDropsTheReadingAtOnceAndLooksUpAgain() async {
        let calls = Calls()
        let m = model(calls: calls)
        m.networkChanged(context("up:en0"))
        _ = guardedRule(m)
        _ = await m.exitLookupTask?.value
        #expect(m.exitReading != nil)
        m.networkChanged(context("up:en0,utun4"))
        #expect(m.exitReadings.isEmpty && m.engineConfiguration.exitCountries.isEmpty)
        _ = await m.exitLookupTask?.value
        #expect(calls.count == 2)
    }

    @Test func removingTheLastRuleStopsTheLookupsAndForgetsTheReading() async {
        let calls = Calls()
        let m = model(calls: calls)
        m.networkChanged(context("up:en0"))
        let rule = guardedRule(m)
        _ = await m.exitLookupTask?.value
        _ = m.deleteRule(rule.id)
        #expect(m.exitReadings.isEmpty && m.exitLookupTask == nil && m.exitTimer == nil)
        #expect(m.engineConfiguration.exitCountries.isEmpty)
    }
}
