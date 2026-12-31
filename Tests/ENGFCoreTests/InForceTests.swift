import Foundation
import Testing
@testable import ENGFCore

@Suite("The configuration in force") struct InForceTests {
    private static let start = Date(timeIntervalSince1970: 1_800_000_000)
    private static let sources: [(InForce.Source, ReferenceInForce.Remember)] = [(.again, .nothing), (.saved, .saved), (.app, .app), (.reverted, .reverted), (.managed, .accepted)]

    @Test func everySequenceIsDecidedAsBefore() {
        var seen: [String: Int] = [:]
        for seed in 0..<3_000 as Range<UInt64> {
            var random = SeededGenerator(seed), now = Self.start
            var state = InForce(), before = ReferenceInForce()
            for step in 0..<60 {
                let label: Comment = "seed \(seed) step \(step)"
                now += random.pick([0, 0.5, 1, 4.5, 5, 9])
                switch Int.random(in: 0..<10, using: &random) {
                case 0..<5:
                    let (source, remember) = random.pick(Self.sources)
                    var given = FilterConfiguration()
                    given.exitReadAt = random.pick([nil, now, now - 1, now - 5])
                    let way = state.way(for: source, exitReadAt: given.exitReadAt)
                    #expect(way == before.way(given, remember), label)
                    seen["strict \(way.isStrict)", default: 0] += 1
                    seen["exit \(way.trustsExit)", default: 0] += 1
                    seen["vpn \(way.trustsVPN)", default: 0] += 1
                    guard !way.isStrict else { continue }
                    if random.one(in: 3) {
                        let fault = ConfigurationFault(kind: random.pick([.onlyEssentials, .rejected]), reason: "why", digest: "d", at: now)
                        let (after, expected) = (state.refused(fault), ReferenceGate.afterRefusal(fault, isStrict: before.isRefused, hadRules: before.hasHadRules))
                        #expect(after == expected, label)
                        seen["\(after.fault.kind)", default: 0] += 1
                        if after.needsStrict { state.strict(); before.isRefused = true }
                    } else {
                        #expect(state.built(source) == before.built(remember), label)
                    }
                case 5 where !before.hasHadRules: state.strict(); before.isRefused = true
                case 5: state.networkChanged(at: now); before.pathChangedAt = now
                case 6, 7:
                    let carries = !random.one(in: 3)
                    #expect(state.observeVPN(carries, at: now) == before.vpnTrust.observe(carries, at: now), label)
                case 8: #expect(state.settleVPN(at: now) == before.vpnTrust.settle(at: now), label)
                default:
                    let last = random.pick([SavedConfiguration.none, .ready(FilterConfiguration()), .keyUnavailable, .keyGone, .damaged(reason: "")])
                    let expected = before.receivedFromApp ? nil : before.retry.delay(after: last)
                    #expect(state.retry(after: last) == expected && state.keyAnswers == before.retry.attempts, label)
                }
                #expect(state.hasApp == before.receivedFromApp, label)
            }
        }
        for kind in ["strict true", "strict false", "exit true", "exit false", "vpn true", "vpn false", "rejected", "rejectedFirst", "onlyEssentials"] {
            #expect(seen[kind, default: 0] > 500, "\(kind) \(seen)")
        }
    }

    @Test func aStartCountsTheAnswersAnew() {
        var state = InForce()
        let delays = (0..<40).map { _ in state.retry(after: .keyGone) }
        #expect(delays.last == .some(nil) && state.keyAnswers == 40)
        state.starts()
        #expect(state.keyAnswers == 0 && (0..<40).map { _ in state.retry(after: .keyGone) } == delays)
    }

    @Test func whatIsSavedIsReadAsBefore() {
        let kinds: [SavedConfiguration] = [.none, .ready(FilterConfiguration()), .keyUnavailable, .keyGone, .damaged(reason: "main"), .damaged(reason: "copy")]
        func name(_ saved: SavedConfiguration) -> String {
            if case .ready = saved { return "ready" }
            return "\(saved)"
        }
        for main in kinds {
            for copy in kinds {
                for wasSaved in [false, true] {
                    var reads = [0, 0]
                    let now = SavedConfiguration.resolve(main: main, previous: { reads[0] += 1; return copy }(), wasSaved: wasSaved, now: Self.start)
                    let before = ReferenceGate.resolve(main: main, previous: { reads[1] += 1; return copy }(), wasSaved: wasSaved, now: Self.start)
                    #expect(name(now.saved) == name(before.saved) && now.fault == before.fault && reads[0] == reads[1], "\(name(main)) \(name(copy)) \(wasSaved)")
                }
            }
        }
    }

    @Test func managedSettingsAreTakenAsBefore() {
        var released = 0
        for seed in 0..<1_000 as Range<UInt64> {
            var random = SeededGenerator(seed), now = Self.start
            var state = ManagedState(), before = ReferenceManagedState()
            for step in 0..<60 {
                now += random.pick([0, 1, 5, 14.9, 15])
                let settings = random.pick([ManagedSettings(mode: .silentDeny), ManagedSettings(mode: .alert)])
                let reading: ManagedPreferences.Reading = random.pick([.absent, .absent, .absent, .valid(settings, payload: Data([UInt8(step)])), .refused("why")])
                let had = state.inForce != nil
                #expect(state.take(reading, at: now) == before.take(reading, at: now), "seed \(seed) step \(step)")
                #expect(state.inForce == before.inForce && state.payload == before.payload && state.refusal == before.refusal && state.awaitsRelease == before.awaitsRelease,
                        "seed \(seed) step \(step)")
                if had, state.inForce == nil { released += 1 }
            }
        }
        #expect(released > 500)
    }
}
