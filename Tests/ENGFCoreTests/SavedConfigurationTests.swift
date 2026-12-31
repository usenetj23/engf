import CryptoKit
import Foundation
import os
import Security
import Testing
@testable import ENGFCore

@Suite("Saved configuration at launch") struct SavedConfigurationTests {
    private static let damaged = SavedConfiguration.damaged(reason: "why")
    private static let ready = SavedConfiguration.ready(FilterConfiguration(rules: [Fx.rule(.deny)]))
    private static let request = Fx.req(host: "other.example")

    private func start(_ main: SavedConfiguration, _ previous: SavedConfiguration, wasSaved: Bool = true) -> (needsStrict: Bool, isReady: Bool, fault: ConfigurationFault.Kind?) {
        let (saved, fault) = SavedConfiguration.resolve(main: main, previous: previous, wasSaved: wasSaved)
        let isReady = if case .ready = saved { true } else { false }
        return (saved.isUnread, isReady, fault?.kind)
    }

    @Test func rulesThatWereSavedAndCannotBeReadLeaveOnlyTheEssentials() {
        #expect(start(Self.damaged, Self.damaged) == (true, false, .unusableSaved))
        #expect(start(Self.damaged, .none) == (true, false, .unusableSaved))
        #expect(start(.none, Self.damaged) == (true, false, .unusableSaved))
        #expect(start(.keyUnavailable, .none) == (true, false, .keyUnavailable))
        #expect(start(.keyUnavailable, Self.ready) == (true, false, .keyUnavailable))
        #expect(start(Self.damaged, .keyUnavailable) == (true, false, .keyUnavailable))
        #expect(start(.none, .keyUnavailable) == (true, false, .keyUnavailable))
    }

    @Test func aKeyThatIsGoneIsToldAndStillAskedFor() {
        for (main, copy) in [(SavedConfiguration.keyGone, SavedConfiguration.none), (.keyGone, .keyGone), (Self.damaged, .keyGone), (.none, .keyGone), (.keyGone, Self.damaged)] {
            let (saved, fault) = SavedConfiguration.resolve(main: main, previous: copy)
            guard case .keyGone = saved else { Issue.record("\(main) \(copy)"); continue }
            #expect(fault?.kind == .unusableSaved && saved.isUnread && !saved.isInForce(nil))
        }
        #expect(start(.keyGone, .keyUnavailable) == (true, false, .keyUnavailable) && start(.keyGone, Self.ready) == (false, true, .restoredPrevious))
    }

    @Test func aFirstInstallationIsNoFailureAndDeletedFilesAre() {
        #expect(start(.none, .none, wasSaved: false) == (false, false, nil))
        #expect(start(.none, .none, wasSaved: true) == (true, false, .unusableSaved))
        #expect(start(.none, Self.ready) == (false, true, .restoredPrevious))
        #expect(start(Self.ready, Self.damaged) == (false, true, nil))
    }

    @Test func theRulesTakeOverOnceTheKeychainAnswers() throws {
        #expect(start(.keyUnavailable, .none).needsStrict)
        let strict = RuleEngine.strict(for: FilterConfiguration(), managed: nil)
        #expect(strict.evaluate(Self.request, now: Fx.t0).action == .deny)
        let config = FilterConfiguration(rules: [Fx.rule(.allow, server: .host("other.example"))], groups: [Fx.group], mode: .silentDeny)
        let prepared = try ConfigurationGate.prepare(config, trustingVPN: false, activeKinds: nil, replacing: strict,
                                                     inspectionInForce: InspectionSettings(), validating: false).get()
        #expect(!prepared.engine.isStrict && prepared.engine.evaluate(Self.request, now: Fx.t0).action == .allow)
    }

    @Test func theKeyIsAskedForUntilTheKeychainSaysThatItHasNone() {
        func delays(_ answers: [SavedConfiguration]) -> [Int?] { var state = InForce(); return answers.map { state.retry(after: $0) } }
        func times(_ count: Int, _ answer: SavedConfiguration) -> [SavedConfiguration] { Array(repeating: answer, count: count) }
        let silent = delays(times(1_000, .keyUnavailable))
        #expect(silent.prefix(30).allSatisfy { $0 == 1 } && silent.dropFirst(30).allSatisfy { $0 == 10 })
        let gone = delays(times(31, .keyGone))
        #expect(gone.prefix(30).allSatisfy { $0 == 1 } && gone.last == .some(nil))
        let late = delays(times(100, .keyUnavailable) + times(31, .keyGone))
        #expect(late[100..<130].allSatisfy { $0 == 1 } && late.last == .some(nil))
        let mixed = delays(times(20, .keyGone) + times(50, .keyUnavailable) + times(11, .keyGone))
        #expect(mixed.dropLast().allSatisfy { $0 != nil } && mixed.last == .some(nil))
        for answer in [SavedConfiguration.none, Self.ready, Self.damaged] { #expect(delays([answer]) == [nil] && !answer.waitsForKey) }
        #expect(SavedConfiguration.keyGone.waitsForKey && SavedConfiguration.keyUnavailable.waitsForKey)
    }

    @Test func theSwitchesSavedLastDecideWhetherAnythingIsBlocked() throws {
        func action(_ change: (inout FilterConfiguration) -> Void, at now: Date = Fx.t0, boot: Date = Fx.t0) throws -> RuleAction {
            var c = FilterConfiguration(rules: [Fx.rule(.allow)])
            change(&c)
            let data = try #require(SavedSwitches(c).data)
            let read = try #require(SavedSwitches.read(data))
            #expect(read == SavedSwitches(c))
            return RuleEngine.strict(for: read.configuration(at: now, boot: boot), managed: nil).evaluate(Self.request, now: now).action
        }
        #expect(try action { _ in } == .deny)
        #expect(try action { $0.monitorOnly = true } == .allow)
        #expect(try action { $0.filterEnabled = false } == .allow)
        #expect(try action { ($0.monitorOnly, $0.lockdown) = (true, true) } == .deny)
        let pause = FilterPause(until: Fx.t0 + 60, bootTime: Fx.t0)
        #expect(try action { $0.pause = pause } == .allow)
        #expect(try action({ $0.pause = pause }, at: Fx.t0 + 61) == .deny)
        #expect(try action({ $0.pause = FilterPause(until: nil, bootTime: Fx.t0) }, boot: Fx.t0 + 600) == .deny)
    }

    @Test func aRecordThatCannotBeReadLetsNothingMoreThrough() {
        for text in ["", "{", "{}", #"{"filterEnabled":false}"#, #"{"filterEnabled":true,"lockdown":false,"monitorOnly":"yes"}"#] { #expect(SavedSwitches.read(Data(text.utf8)) == nil) }
        #expect(SavedSwitches.read(Data(repeating: 32, count: 5_000)) == nil)
    }

    @Test func managedSettingsStandAboveTheSwitches() throws {
        var c = FilterConfiguration()
        (c.monitorOnly, c.filterEnabled) = (true, false)
        let managed = ManagedSettings(mode: .silentAllow)
        let engine = RuleEngine.strict(for: SavedSwitches(c).configuration(), managed: managed)
        #expect(engine.evaluate(Self.request, now: Fx.t0).action == .deny)
    }

    @Test func theFaultNamesWhatPassesAndStaysVisible() {
        func text(_ kind: ConfigurationFault.Kind) -> String { Localization.inEnglish { ConfigurationFault(kind: kind, reason: "why").summary } }
        for kind in [ConfigurationFault.Kind.unusableSaved, .keyUnavailable] {
            #expect(text(kind).contains("only what the Mac needs goes through") && text(kind).hasSuffix("why") && kind.isRefusal)
        }
        #expect(!ConfigurationFault.Kind.keyLate.isRefusal && text(.keyLate).contains("came into force late"))
        var watch = ConfigurationWatch()
        watch.sent(Data("u".utf8), at: Fx.t0)
        watch.reported(ConfigurationFault(kind: .unusableSaved, reason: "why"))
        let resends = watch.heard(digest: "", at: Fx.t0 + 60)
        #expect(resends)
    }

    @Test func aLateKeyReplacesTheWaitingFault() {
        let outbox = FilterOutbox()
        outbox.add(.configurationFault(ConfigurationFault(kind: .keyUnavailable, reason: "why")))
        outbox.add(.configurationFault(ConfigurationFault(kind: .unusableSaved, reason: "why")))
        outbox.add(.configurationFault(ConfigurationFault(kind: .keyLate, reason: "late")))
        let kinds = outbox.take(at: 100).compactMap { if case .configurationFault(let fault) = $0 { fault.kind } else { nil } }
        #expect(kinds == [.keyLate])
    }

    @Test func theCopyIsNoLooserThanWhatItStandsInFor() throws {
        var newer = FilterConfiguration(rules: [Fx.rule(.deny)], groups: [Fx.group]), older = FilterConfiguration(rules: [Fx.rule(.allow)], groups: [Fx.group])
        newer.lockdown = true
        (older.filterEnabled, older.monitorOnly, older.pause) = (false, true, FilterPause(until: Date() + 600))
        let refused = ConfigurationFault(kind: .onlyEssentials, reason: "why")
        func used(_ saved: FilterConfiguration, _ copy: FilterConfiguration) throws -> FilterConfiguration {
            var tries = 0
            let start = ConfigurationGate.firstUsable(saved, previous: { copy }, build: { configuration in
                tries += 1
                return tries == 1 ? .failure(refused) : ConfigurationGate.prepare(configuration, trustingVPN: false, activeKinds: nil, replacing: nil, inspectionInForce: InspectionSettings())
            })
            #expect(start.restored != nil && start.configuration.rules == copy.rules)
            return start.configuration
        }
        func switches(_ configuration: FilterConfiguration) -> SavedSwitches { var s = SavedSwitches(configuration); (s.risky, s.riskyRules, s.waitingRules) = (nil, nil, nil); return s }
        #expect(switches(try used(newer, older)) == switches(newer))
        #expect(switches(try used(older, newer)) == switches(newer))
        let boot = Fx.t0 - 600
        var short = older
        short.pause = FilterPause(until: Fx.t0 + 60, bootTime: boot)
        older.pause = FilterPause(until: nil, bootTime: boot)
        #expect(SavedSwitches(older).tightening(short, at: Fx.t0, boot: boot).pause == short.pause)
        #expect(SavedSwitches(short).tightening(older, at: Fx.t0, boot: boot).pause == short.pause)
        #expect(SavedSwitches(older).tightening(older, at: Fx.t0, boot: boot).pause == older.pause)
    }

    @Test func onlyRulesThatWereReadAreReportedAsInForce() {
        #expect(Self.ready.isInForce(nil))
        #expect(!Self.ready.isInForce(ConfigurationFault(kind: .restoredPrevious, reason: "why")))
        #expect(!SavedConfiguration.none.isInForce(nil) && !Self.damaged.isInForce(nil) && !SavedConfiguration.keyUnavailable.isInForce(nil))
    }

    @Test func whatWaitsToBeKeptEndsWithoutTheMainFileToo() throws {
        let older = FilterConfiguration(rules: [Fx.rule(.allow)], groups: [Fx.group])
        var risky = older
        (risky.lockdown, risky.mode) = (true, .silentDeny)
        risky.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: [.lockdown, .silentDeny, .denyAll])
        let sent = RevertGuard.receive(risky, inForce: older, now: Fx.t0).configuration
        #expect(sent.revertWindow?.plan?.kinds == [.lockdown, .silentDeny])
        let data = try #require(SavedSwitches(sent).data)
        let switches = try #require(SavedSwitches.read(data))
        for taken in [switches.tightening(older, at: Fx.t0), switches.configuration(at: Fx.t0)] {
            #expect(taken.lockdown && taken.mode == .silentDeny && taken.revertWindow?.id == sent.revertWindow?.id)
            #expect(RevertGuard.expire(taken, now: Fx.t0 + 59) == nil)
            let ended = try #require(RevertGuard.expire(taken, now: Fx.t0 + 60)).configuration
            #expect(!ended.lockdown && ended.mode == .alert && ended.rules == taken.rules && ended.revertWindow == nil)
        }
    }

    @Test func thePlainFileHoldsNoRule() throws {
        var older = FilterConfiguration(rules: [Fx.rule(.deny, server: .host("private.example"))], groups: [Fx.group])
        older.rules[0].name = "Private name"
        var next = older
        next.rules[0].condition.server = .any
        next.rules.append(Fx.rule(.deny))
        (next.lockdown, next.vpnKillSwitch) = (true, true)
        next.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: Set(RiskyChange.allCases))
        let sent = RevertGuard.receive(next, inForce: older, now: Fx.t0).configuration
        #expect(sent.revertWindow?.plan?.rules == older.rules && sent.revertWindow?.plan?.disabledRules == [next.rules[1].id])
        let data = try #require(SavedSwitches(sent).data), text = String(decoding: data, as: UTF8.self)
        for secret in ["private.example", "Private name"] { #expect(!text.contains(secret)) }
        let read = try #require(SavedSwitches.read(data))
        #expect(read.window?.plan?.kinds == [.lockdown] && read.waiting == [.lockdown, .denyAll, .vpnKillSwitch])
        #expect(read.riskyRules == Set(next.rules.map(\.id)) && read.waitingRules == read.riskyRules)
    }

    @Test func aKeptRuleDoesNotHideAnotherOfItsKind() throws {
        var route = Fx.rule(.allow)
        (route.routeVia, route.routeIfUnavailable) = (.interface(name: "en0"), .block)
        for (old, new) in [(route, route), (Fx.rule(.deny), Fx.rule(.deny))] {
            var (kept, late) = (old, new)
            (kept.id, late.id) = (UUID(), UUID())
            let before = FilterConfiguration(rules: [kept], groups: [Fx.group])
            var open = FilterConfiguration(rules: [kept, late], groups: [Fx.group])
            open.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: Set(RiskyChange.allCases))
            open = RevertGuard.receive(open, inForce: before, now: Fx.t0).configuration
            #expect(open.revertWindow?.plan?.disabledRules == [late.id])
            let putBack = try #require(RevertGuard.expire(open, now: Fx.t0 + 60)).configuration
            let taken = SavedSwitches(putBack).tightening(open, at: Fx.t0 + 61)
            let ended = try #require(RevertGuard.expire(taken, now: Fx.t0 + 61)).configuration
            #expect(ended.rules.map(\.isEnabled) == [true, false])
            var third = late
            third.id = UUID()
            var all = open
            all.revertWindow = nil
            let inForce = all
            all.rules.append(third)
            all.revertWindow = RevertWindow(deadline: Fx.t0 + 90, kinds: Set(RiskyChange.allCases))
            all = RevertGuard.receive(all, inForce: inForce, now: Fx.t0 + 30).configuration
            #expect(SavedSwitches(all).waitingRules == [third.id])
            #expect(SavedSwitches(all).tightening(open, at: Fx.t0 + 31).revertWindow == nil)
            var byKind = SavedSwitches(all)
            (byKind.riskyRules, byKind.waitingRules) = (nil, nil)
            #expect(byKind.tightening(open, at: Fx.t0 + 31).revertWindow?.plan?.disabledRules == [late.id])
        }
    }

    @Test func theIDsOfTheRulesHaveALimit() throws {
        func file(_ count: Int) throws -> SavedSwitches {
            let rules = (0..<count).map { _ in var rule = Fx.rule(.deny); rule.id = UUID(); return rule }
            var configuration = FilterConfiguration(rules: rules, groups: [Fx.group])
            configuration.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: [.denyAll])
            let sent = RevertGuard.receive(configuration, inForce: FilterConfiguration(), now: Fx.t0).configuration
            let data = try #require(SavedSwitches(sent).data)
            return try #require(SavedSwitches.read(data))
        }
        let most = try file(SavedSwitches.maximumRules), more = try file(SavedSwitches.maximumRules + 1)
        #expect(most.riskyRules?.count == SavedSwitches.maximumRules && most.waitingRules == most.riskyRules)
        #expect(more.riskyRules == nil && more.waitingRules == nil && more.risky == [.denyAll])
    }

    @Test func theWindowOfTheCopyHoldsOnlyWhatWasNotKept() throws {
        func opened(_ change: (inout FilterConfiguration) -> Void) -> FilterConfiguration {
            var c = FilterConfiguration(groups: [Fx.group])
            change(&c)
            c.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: Set(RiskyChange.allCases))
            return RevertGuard.receive(c, inForce: FilterConfiguration(groups: [Fx.group]), now: Fx.t0).configuration
        }
        var route = Fx.rule(.allow)
        (route.routeVia, route.routeIfUnavailable) = (.interface(name: "en0"), .block)
        let copy = opened { $0.vpnKillSwitch = true; $0.rules = [Fx.rule(.deny), route] }
        #expect(copy.revertWindow?.plan?.kinds == [.denyAll, .vpnKillSwitch, .routeKillSwitch])
        var kept = copy
        kept.revertWindow = nil
        let whole = SavedSwitches(kept).tightening(copy, at: Fx.t0)
        #expect(whole.revertWindow == nil && whole.vpnKillSwitch && whole.rules == copy.rules)
        #expect(SavedSwitches(copy).tightening(copy, at: Fx.t0).revertWindow?.plan == copy.revertWindow?.plan)
        #expect(SavedSwitches(FilterConfiguration()).tightening(copy, at: Fx.t0).revertWindow?.plan == copy.revertWindow?.plan)
        kept.rules[0].isEnabled = false
        let part = SavedSwitches(kept).tightening(copy, at: Fx.t0)
        #expect(part.revertWindow?.plan?.kinds == [.denyAll])
        let ended = try #require(RevertGuard.expire(part, now: Fx.t0 + 60)).configuration
        #expect(ended.vpnKillSwitch && ended.rules.map(\.isEnabled) == [false, true])
    }

    @Test func ofTwoWindowsTheLaterDeadlineCounts() {
        let start = FilterConfiguration()
        var first = start
        first.mode = .silentDeny
        first.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: [.silentDeny])
        first = RevertGuard.receive(first, inForce: start, now: Fx.t0).configuration
        var second = first
        second.lockdown = true
        second.revertWindow = RevertWindow(id: first.revertWindow!.id, deadline: Fx.t0 + 110, kinds: [.silentDeny, .lockdown])
        second = RevertGuard.receive(second, inForce: first, now: Fx.t0 + 50).configuration
        for (last, copy) in [(second, first), (first, second)] {
            let taken = SavedSwitches(last).tightening(copy, at: Fx.t0 + 55)
            #expect(taken.lockdown && taken.revertWindow?.plan?.kinds == [.silentDeny, .lockdown])
            #expect(RevertGuard.expire(taken, now: Fx.t0 + 109) == nil)
            let ended = RevertGuard.expire(taken, now: Fx.t0 + 110)?.configuration
            #expect(ended?.lockdown == false && ended?.mode == .alert)
        }
    }

    @Test func aDeadlineFurtherAheadThanAnyWindowIsOver() {
        var open = FilterConfiguration(mode: .silentDeny)
        open.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: [.silentDeny])
        open = RevertGuard.receive(open, inForce: FilterConfiguration(), now: Fx.t0).configuration
        #expect(RevertGuard.expire(open, now: Fx.t0 + 60 - RevertWindow.maximumSeconds) == nil)
        #expect(RevertGuard.expire(open, now: Fx.t0 + 59 - RevertWindow.maximumSeconds)?.configuration.mode == .alert)
    }

    @Test func whatWasKeptSinceTheCopyStays() {
        var open = FilterConfiguration()
        open.lockdown = true
        open.revertWindow = RevertWindow(deadline: Fx.t0 + 60, kinds: [.lockdown])
        open = RevertGuard.receive(open, inForce: FilterConfiguration(), now: Fx.t0).configuration
        var kept = open
        kept.revertWindow = nil
        #expect(open.revertWindow != nil && SavedSwitches(kept).tightening(open, at: Fx.t0).revertWindow == nil)
        #expect(SavedSwitches(FilterConfiguration()).tightening(open, at: Fx.t0).revertWindow == open.revertWindow)
    }

    @Test func theStricterModeCounts() throws {
        func mode(_ saved: OperatingMode, over older: OperatingMode) -> OperatingMode {
            SavedSwitches(FilterConfiguration(mode: saved)).tightening(FilterConfiguration(mode: older), at: Fx.t0).mode
        }
        #expect(mode(.silentDeny, over: .alert) == .silentDeny && mode(.alert, over: .silentDeny) == .silentDeny)
        #expect(mode(.alert, over: .silentAllow) == .alert && mode(.silentAllow, over: .alert) == .alert)
        let first = try #require(SavedSwitches.read(Data(#"{"filterEnabled":true,"lockdown":true,"monitorOnly":false}"#.utf8)))
        let taken = first.tightening(FilterConfiguration(mode: .silentAllow), at: Fx.t0)
        #expect(taken.lockdown && taken.mode == .silentAllow && first.mode == nil)
    }

    @Test func aNewKeyIsMadeOnlyWhenThereIsNone() {
        let added = OSAllocatedUnfairLock(initialState: 0)
        func key(_ status: OSStatus) -> KeychainVaultKey {
            KeychainVaultKey(service: "test", account: "test", copy: { _ in (status, nil) }, add: { _ in added.withLock { $0 += 1 }; return errSecSuccess })
        }
        #expect([errSecInteractionNotAllowed, errSecNotAvailable, errSecAuthFailed].allSatisfy { key($0).key() == nil })
        #expect(key(errSecItemNotFound).existing() == .gone && added.withLock { $0 } == 0)
        let fresh = key(errSecItemNotFound), made = fresh.key()
        #expect(made != nil && fresh.key() == made && added.withLock { $0 } == 1)
    }

    @Test func theAnswerOfTheKeychainIsReadExactly() {
        typealias Found = KeychainVaultKey.Found
        let bytes = Data(repeating: 7, count: 32)
        #expect(Found(errSecSuccess, bytes) == .key(SymmetricKey(data: bytes)))
        #expect(Found(errSecItemNotFound, nil) == .gone && Found(errSecSuccess, Data([1])) == .gone)
        #expect([errSecInteractionNotAllowed, errSecNotAvailable, errSecAuthFailed].allSatisfy { Found($0, nil) == .silent })
    }
}
