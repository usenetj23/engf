import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule set that fails safe") struct ConfigurationGateTests {
    static func configuration(_ rules: [Rule], hostGroups: [HostGroup] = []) -> FilterConfiguration {
        FilterConfiguration(rules: rules, groups: [Fx.group], profile: Fx.profileAll, mode: .silentAllow, hostGroups: hostGroups)
    }

    static func data(_ configuration: FilterConfiguration, contents: [ConfigurationUpdate.Content] = []) -> Data {
        FilterIPC.encode(ConfigurationUpdate(configuration: configuration, contents: contents))!
    }

    static func prepared(_ c: FilterConfiguration, over previous: RuleEngine? = nil) -> Result<ConfigurationGate.Prepared, ConfigurationFault> {
        ConfigurationGate.prepare(c, trustingVPN: false, activeKinds: nil, replacing: previous, inspectionInForce: InspectionSettings())
    }

    @Test func garbageIsRejectedWithItsDigest() {
        let bytes = Data("not json".utf8)
        guard case .failure(let fault) = ConfigurationGate.decode(bytes) else { Issue.record("accepted"); return }
        #expect(fault.kind == .rejected && fault.digest == ConfigurationWatch.digest(of: bytes))
    }

    @Test func anOversizedUpdateIsRejectedBeforeDecoding() {
        let bytes = Self.data(Self.configuration([]))
        guard case .failure(let fault) = ConfigurationGate.decode(bytes, maximumBytes: 10) else { Issue.record("accepted"); return }
        #expect(fault.kind == .rejected)
    }

    @Test func aRuleForAMissingHostGroupIsRejectedAndNamed() {
        var rule = Fx.rule(.deny, server: .group(UUID()))
        rule.name = "Block tracker set"
        guard case .failure(let fault) = ConfigurationGate.decode(Self.data(Self.configuration([rule]))) else { Issue.record("accepted"); return }
        #expect(fault.reason.contains("Block tracker set") && fault.reason.contains("host group"))
    }

    @Test func missingPortGroupAppGroupScheduleAndRuleGroupAreRejected() {
        let other = RuleGroup(name: "Gone")
        let cases = [Fx.rule(.deny, port: .group(UUID())), Fx.rule(.deny, app: .group(UUID())), Fx.rule(.deny, group: other)]
        for rule in cases { #expect(!ConfigurationValidator.problems(in: Self.configuration([rule])).isEmpty) }
        var scheduled = Fx.rule(.deny)
        scheduled.scheduleID = UUID()
        #expect(!ConfigurationValidator.problems(in: Self.configuration([scheduled])).isEmpty)
    }

    @Test func aSeparatorWithoutItsScheduleOnlyMarksTheRule() {
        for (action, applies) in [(RuleAction.deny, true), (.ask, false), (.allow, false)] {
            var rule = Fx.rule(action)
            rule.sectionScheduleID = UUID()
            let c = Self.configuration([rule])
            #expect(ConfigurationValidator.check(c).map(\.ruleID) == [rule.id] && ConfigurationValidator.problems(in: c).isEmpty)
            guard case .success = ConfigurationGate.decode(Self.data(c)) else { Issue.record("rejected"); return }
            #expect(RuleEngine(c).evaluate(Fx.req(), now: Fx.t0).matchedRuleID == (applies ? rule.id : nil), "\(action)")
        }
    }

    @Test func problemsNameTheirRules() {
        let good = Fx.rule(.deny), pattern = Fx.rule(.deny, server: .regex("(")), port = Fx.rule(.allow, port: .group(UUID()))
        var c = Self.configuration([good, pattern, port])
        #expect(ConfigurationValidator.check(c).map(\.ruleID) == [pattern.id, port.id])
        #expect(ConfigurationValidator.check(c).map(\.text) == ConfigurationValidator.problems(in: c))
        c.rules = [good]
        c.appGroups = [AppGroup(name: "Tools", scheduleID: UUID())]
        #expect(ConfigurationValidator.check(c).map(\.ruleID) == [nil])
    }

    @Test func aDisabledRuleWithAMissingReferenceDoesNotBlock() {
        #expect(ConfigurationValidator.problems(in: Self.configuration([Fx.rule(.deny, server: .group(UUID()), enabled: false)])).isEmpty)
    }

    @Test func blocklistContentThatDisagreesWithItsVersionIsRejected() {
        let list = Fx.blocklist(["bad.example"])
        var stripped = Self.configuration([])
        stripped.blocklists = [list]
        stripped.blocklists[0].entries = []
        let content = ConfigurationUpdate.Content(version: list.version, entries: [])
        guard case .failure = ConfigurationGate.decode(Self.data(stripped, contents: [content])) else { Issue.record("accepted"); return }
    }

    @Test func aValidUpdateDecodes() {
        let rule = Fx.rule(.deny, server: .host("bad.example"))
        guard case .success(let update) = ConfigurationGate.decode(Self.data(Self.configuration([rule]))) else { Issue.record("rejected"); return }
        #expect(update.configuration.rules.count == 1)
    }

    @Test func anInvalidConfigurationLeavesTheEngineInForceAnsweringAsBefore() {
        let old = Self.prepared(Self.configuration([Fx.rule(.deny, server: .host("bad.example"))]))
        guard case .success(let inForce) = old else { Issue.record("old rules did not build"); return }
        let request = Fx.req(host: "bad.example")
        let before = inForce.engine.evaluate(request, now: Fx.t0)

        var broken = Fx.rule(.allow, server: .group(UUID()))
        broken.name = "Broken"
        let result = Self.prepared(Self.configuration([broken]), over: inForce.engine)
        guard case .failure(let fault) = result else { Issue.record("accepted"); return }
        #expect(fault.kind == .rejected)
        let after = inForce.engine.evaluate(request, now: Fx.t0)
        #expect(after.action == .deny && after.action == before.action && after.matchedRuleID == before.matchedRuleID)
    }

    @Test func aValidConfigurationReplacesTheEngine() {
        guard case .success(let first) = Self.prepared(Self.configuration([Fx.rule(.deny, server: .host("bad.example"))])),
              case .success(let second) = Self.prepared(Self.configuration([Fx.rule(.allow, server: .host("bad.example"))]), over: first.engine)
        else { Issue.record("did not build"); return }
        let request = Fx.req(host: "bad.example")
        #expect(first.engine.evaluate(request, now: Fx.t0).action == .deny)
        #expect(second.engine.evaluate(request, now: Fx.t0).action == .allow)
    }

    @Test func inspectionIsBuiltOnlyWhenItsSettingsChange() {
        var changed = Self.configuration([])
        changed.inspection = InspectionSettings(identifies: true)
        guard case .success(let a) = Self.prepared(changed), case .success(let b) = Self.prepared(Self.configuration([])) else { Issue.record("did not build"); return }
        #expect(a.inspection?.identifies == true)
        #expect(b.inspection == nil)
    }


    @Test func aDamagedMainFileFallsBackToThePreviousCopyAndReportsIt() {
        let previous = SavedConfiguration.read(Self.configurationBytes([Fx.rule(.deny, server: .host("bad.example"))]))
        let main = SavedConfiguration.read(Data("{".utf8))
        let (saved, fault) = SavedConfiguration.resolve(main: main, previous: previous)
        guard case .ready(let config) = saved else { Issue.record("no fallback"); return }
        #expect(config.rules.count == 1 && fault?.kind == .restoredPrevious)
    }

    @Test func bothCopiesDamagedStartsWithoutSavedRulesAndReportsIt() {
        let bad = SavedConfiguration.read(Data("{".utf8))
        let (saved, fault) = SavedConfiguration.resolve(main: bad, previous: bad)
        guard case .damaged = saved else { Issue.record("used a damaged copy"); return }
        #expect(fault?.kind == .unusableSaved)
    }

    @Test func aGoodMainFileReportsNothingAndIsNotReplacedByThePreviousCopy() {
        let main = SavedConfiguration.read(Self.configurationBytes([Fx.rule(.deny)]))
        let (saved, fault) = SavedConfiguration.resolve(main: main, previous: .damaged(reason: "should not be read"))
        guard case .ready = saved else { Issue.record("not used"); return }
        #expect(fault == nil)
    }

    @Test func aSealedFileWhoseKeyIsMissingIsNotReplacedByTheCopy() {
        let (saved, fault) = SavedConfiguration.resolve(main: .keyUnavailable, previous: .none)
        guard case .keyUnavailable = saved else { Issue.record("changed"); return }
        #expect(fault?.kind == .keyUnavailable)
    }

    @Test func aSavedConfigurationWithADanglingReferenceIsStillUsedAtLaunch() {
        let saved = SavedConfiguration.read(Self.configurationBytes([Fx.rule(.deny, server: .group(UUID()))]))
        guard case .ready = saved else { Issue.record("starting without rules would be worse"); return }
    }

    static func configurationBytes(_ rules: [Rule]) -> Data { FilterIPC.encode(configuration(rules))! }


    @Test func theSameRefusedBytesAreNotSentAgainAndTheFaultClearsOnceInSync() {
        var watch = ConfigurationWatch()
        let sent = Data("update".utf8)
        let digest = ConfigurationWatch.digest(of: sent)
        let t = Fx.t0
        watch.sent(sent, at: t)
        watch.reported(ConfigurationFault(kind: .rejected, reason: "x", digest: digest, at: t))
        let again = watch.heard(digest: "old", at: t.addingTimeInterval(60))
        #expect(!again)
        #expect(watch.health.fault != nil && !watch.health.isInSync)

        let next = Data("next".utf8)
        watch.sent(next, at: t.addingTimeInterval(61))
        let resent = watch.heard(digest: "old", at: t.addingTimeInterval(120))
        let inSync = watch.heard(digest: ConfigurationWatch.digest(of: next), at: t.addingTimeInterval(130))
        #expect(resent && !inSync)
        #expect(watch.health.fault == nil && watch.health.isInSync)
    }

    @Test func aFaultIsCarriedAsAnIPCEvent() throws {
        let fault = ConfigurationFault(kind: .restoredPrevious, reason: "r", at: Fx.t0)
        let data = try #require(FilterIPC.encode([FilterIPC.Event.configurationFault(fault)]))
        let back = try #require(FilterIPC.decode([FilterIPC.Event].self, from: data))
        guard case .configurationFault(let f) = back[0] else { Issue.record("wrong event"); return }
        #expect(f == fault)
    }

    @Test func rangesOfTooManyNetworksAreRefusedWithAReason() throws {
        var c = FilterConfiguration()
        c.hostGroups = (0..<2).map { HostGroup(name: "H\($0)", entries: Array(repeating: "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", count: 40_000)) }
        guard case .failure(let fault) = ConfigurationGate.decode(Self.data(c)) else { Issue.record("accepted"); return }
        #expect(fault.kind == .rejected && Localization.inEnglish { shown(fault.reason) }.contains(" networks in the ranges of host groups (at most "), "\(fault.reason)")
    }
}
