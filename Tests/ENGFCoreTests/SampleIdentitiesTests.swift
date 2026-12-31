import Foundation
import Testing
@testable import ENGFCore

@Suite("Traffic samples by program id") struct SampleIdentitiesTests {
    private func sample(_ app: AppIdentity, _ bytes: UInt64 = 100) -> FilterIPC.Event {
        .sample(app: app, bytesIn: bytes, bytesOut: 1, at: Fx.t0)
    }

    private struct Announcer {
        private let outbox = FilterOutbox()
        private var now: TimeInterval = 100
        func reset() { outbox.newApp() }
        mutating func compact(_ batch: [FilterIPC.Event]) -> [FilterIPC.Event] {
            batch.flatMap { event in
                now += 1
                outbox.add(event)
                return outbox.take(at: now)
            }
        }
    }

    private func deliver(_ batches: [[FilterIPC.Event]], announcer: inout Announcer,
                         resolver: inout SampleIdentities.Resolver) throws -> [TrafficSampleEvent] {
        try batches.flatMap { batch in
            let data = try #require(FilterIPC.encode(announcer.compact(batch)))
            let decoded = try #require(FilterIPC.decode([FilterIPC.Event].self, from: data))
            return decoded.compactMap { resolver.resolve($0) }
        }
    }

    @Test func theAppGetsEveryIdentityItWasSentAndLaterSamplesByID() throws {
        var announcer = Announcer(), resolver = SampleIdentities.Resolver()
        let first = announcer.compact([sample(Fx.slack), sample(Fx.slack, 7), sample(Fx.safari)])
        guard case .sample = first[0], case .appSample(let id, 7, 1, _) = first[1], case .sample = first[2] else {
            Issue.record("expected a whole sample, one by id, a whole one: \(first)"); return
        }
        #expect(id == Fx.slack.id)
        var fresh = Announcer()
        let samples = try deliver([[sample(Fx.slack)], [sample(Fx.slack, 5), sample(Fx.node)]], announcer: &fresh, resolver: &resolver)
        #expect(samples.map(\.app) == [Fx.slack, Fx.slack, Fx.node])
        #expect(samples.map(\.bytesIn) == [100, 5, 100])
    }

    @Test func aSampleOfAnUnknownProgramIsDroppedNotGivenAnIdentity() {
        var resolver = SampleIdentities.Resolver()
        #expect(resolver.resolve(.appSample(appID: Fx.slack.id, bytesIn: 1, bytesOut: 1, at: Fx.t0)) == nil)
        #expect(resolver.resolve(.closed(id: "x", at: Fx.t0)) == nil)
    }

    @Test func aNewConnectionOrAChangedIdentityIsSentWholeAgain() throws {
        var announcer = Announcer(), resolver = SampleIdentities.Resolver()
        _ = announcer.compact([sample(Fx.slack)])
        announcer.reset()
        guard case .sample = announcer.compact([sample(Fx.slack)])[0] else { Issue.record("not sent whole after a reset"); return }
        var changed = Fx.slack
        changed.name = "Slack Beta"
        let samples = try deliver([[sample(changed), sample(changed)]], announcer: &announcer, resolver: &resolver)
        #expect(samples.map(\.app.name) == ["Slack Beta", "Slack Beta"])
    }

    @Test func pastTheLimitSamplesStayWhole() {
        var announcer = Announcer()
        let apps = (0...FilterLimits.sampleApps).map { AppIdentity(name: "a\($0)", path: "/bin/a\($0)", signing: .adHoc) }
        _ = announcer.compact(apps.map { sample($0) })
        let again = announcer.compact(apps.suffix(2).map { sample($0) })
        guard case .appSample = again[0], case .sample = again[1] else { Issue.record("expected by id, then whole: \(again)"); return }
    }

    @Test func aFullResolverIsClearedWithTheNextConnection() throws {
        let apps = (0..<FilterLimits.sampleApps).map { AppIdentity(name: "a\($0)", path: "/bin/a\($0)", signing: .adHoc) }
        var announcer = Announcer(), resolver = SampleIdentities.Resolver()
        _ = try deliver([apps.map { sample($0) }], announcer: &announcer, resolver: &resolver)
        announcer.reset()
        resolver.reset()
        let late = AppIdentity(name: "late", path: "/bin/late", signing: .adHoc)
        let samples = try deliver([[sample(late)], [sample(late, 9)]], announcer: &announcer, resolver: &resolver)
        #expect(samples.map(\.app) == [late, late])
        #expect(samples.map(\.bytesIn) == [100, 9])
    }

    @Test func withoutTheResetAFullResolverWouldDropALateProgram() throws {
        let apps = (0..<FilterLimits.sampleApps).map { AppIdentity(name: "a\($0)", path: "/bin/a\($0)", signing: .adHoc) }
        var announcer = Announcer(), resolver = SampleIdentities.Resolver()
        _ = try deliver([apps.map { sample($0) }], announcer: &announcer, resolver: &resolver)
        announcer.reset()
        let late = AppIdentity(name: "late", path: "/bin/late", signing: .adHoc)
        let samples = try deliver([[sample(late)], [sample(late, 9)]], announcer: &announcer, resolver: &resolver)
        #expect(samples.count == 1)
    }

    @Test func aBatchOfSamplesIsMuchSmaller() throws {
        let apps = [Fx.slack, Fx.safari, Fx.node]
        let batch: [FilterIPC.Event] = (0..<500).flatMap { i -> [FilterIPC.Event] in
            let app = apps[i % apps.count]
            return [.traffic(id: "flow-\(i)", bytesSent: 1, bytesReceived: 100, at: Fx.t0), sample(app)]
        }
        var announcer = Announcer()
        let whole = try #require(FilterIPC.encode(batch)).count
        let compact = try #require(FilterIPC.encode(announcer.compact(batch))).count
        #expect(Double(compact) < Double(whole) * 0.6)
    }
}
