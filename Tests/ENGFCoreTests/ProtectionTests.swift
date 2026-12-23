import Foundation
import Testing
@testable import ENGFCore

@Suite("Priority rules") struct PriorityRuleTests {
    private func priority(_ rule: Rule) -> Rule { var r = rule; r.isPriority = true; return r }

    @Test func aPriorityBroadAllowBeatsANarrowerBlocklistEntry() {
        let list = Fx.blocklist(["*.slack.com"])
        let allow = Fx.rule(.allow, app: .app(Fx.slack.ref()))
        #expect(Fx.engine([allow], blocklists: [list]).evaluate(Fx.req()).action == .deny)
        let verdict = Fx.engine([priority(allow)], blocklists: [list]).evaluate(Fx.req())
        #expect(verdict.action == .allow && verdict.matchedRuleID == allow.id)
    }

    @Test func aPriorityDenyBeatsAMoreSpecificAllow() {
        let deny = priority(Fx.rule(.deny))
        let allow = Fx.rule(.allow, app: .app(Fx.slack.ref()), server: .host("wss-primary.slack.com"), port: .single(443))
        #expect(Fx.engine([deny, allow]).evaluate(Fx.req()).matchedRuleID == deny.id)
    }

    @Test func betweenPriorityRulesTheUsualOrderApplies() {
        let broad = priority(Fx.rule(.deny))
        let narrow = priority(Fx.rule(.allow, server: .domain("slack.com")))
        #expect(Fx.engine([broad, narrow]).evaluate(Fx.req()).matchedRuleID == narrow.id)
        let tie = priority(Fx.rule(.deny, server: .domain("slack.com"), created: Fx.t0.addingTimeInterval(-60)))
        #expect(Fx.engine([narrow, tie]).evaluate(Fx.req()).matchedRuleID == tie.id)
    }

    @Test func rulesSavedBeforePriorityDecodeAsOrdinaryRules() throws {
        let rule = priority(Fx.rule(.allow, server: .domain("slack.com")))
        let data = try JSONEncoder().encode(rule)
        #expect(try JSONDecoder().decode(Rule.self, from: data).isPriority)
        var object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["isPriority"] = nil
        let old = try JSONDecoder().decode(Rule.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(!old.isPriority && old.id == rule.id && old.condition == rule.condition)
    }

    @Test func priorityChangesTheCompiledEngine() {
        let rule = Fx.rule(.allow)
        let plain = RuleEngine.Configuration(rules: [rule], groups: [Fx.group])
        let raised = RuleEngine.Configuration(rules: [priority(rule)], groups: [Fx.group])
        #expect(plain.fingerprint != raised.fingerprint)
    }

    @Test func aPriorityRuleIsNeverRedundantToAnOrdinaryOne() {
        let broad = Fx.rule(.allow)
        let narrow = priority(Fx.rule(.allow, server: .domain("slack.com")))
        #expect(!RuleAnalyzer.covers(broad, narrow))
        #expect(RuleAnalyzer.covers(priority(broad), Fx.rule(.allow, server: .domain("slack.com"))))
        let suggestions = RuleAnalyzer.suggestions(rules: [broad, narrow], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true })
        #expect(!suggestions.contains { $0.kind == .redundant })
        #expect(suggestions.map(\.kind) == [.idlePriority])
    }

    @Test func aPriorityThatPicksTheRouteOrExtrasIsNotNeedless() {
        var broad = priority(Fx.rule(.allow))
        broad.routeVia = .interface(name: "en1")
        var narrow = Fx.rule(.allow, server: .domain("slack.com"))
        narrow.routeVia = .interface(name: "en0")
        let routed = RuleAnalyzer.suggestions(rules: [broad, narrow], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true })
        #expect(!routed.contains { $0.kind == .idlePriority })
        var sounding = priority(Fx.rule(.allow))
        sounding.extras = RuleExtras(sound: "Glass")
        let plain = Fx.rule(.allow, server: .domain("slack.com"))
        let extras = RuleAnalyzer.suggestions(rules: [plain, sounding], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true })
        #expect(!extras.contains { $0.kind == .idlePriority })
    }
}

@Suite("Programs pinned by path") struct PinnedProgramTests {
    private static let built = "1111111111111111111111111111111111111111"
    private static let rebuilt = "2222222222222222222222222222222222222222"

    private func tool(_ hash: String?) -> AppIdentity {
        AppIdentity(name: "node", path: "/opt/homebrew/bin/node", signing: CodeSigning(kind: .adHoc, cdhash: hash))
    }

    @Test func aPathRefIsPinnedToTheCodeThatRan() {
        let ref = tool(Self.built).ref()
        #expect(ref.identifyBy == .path && ref.pinnedHash == Self.built)
        #expect(Fx.slack.ref().pinnedHash == nil)
        #expect(tool(nil).ref().pinnedHash == nil)
    }

    @Test func aPinnedRefMatchesOnlyThatBuild() {
        let ref = tool(Self.built).ref()
        #expect(ref.matches(tool(Self.built)))
        #expect(!ref.matches(tool(Self.rebuilt)) && !ref.matches(tool(nil)))
        #expect(ref.isChangedProgram(tool(Self.rebuilt)) && !ref.isChangedProgram(tool(Self.built)))
        var any = ref
        any.pinnedHash = nil
        #expect(any.matches(tool(Self.rebuilt)) && !any.isChangedProgram(tool(Self.rebuilt)))
    }

    @Test func aReplacedProgramFallsToTheModeAndSaysWhy() {
        let allow = Fx.rule(.allow, app: .app(tool(Self.built).ref()))
        let engine = Fx.engine([allow], mode: .silentDeny)
        #expect(engine.evaluate(Fx.req(tool(Self.built))).matchedRuleID == allow.id)
        let verdict = engine.evaluate(Fx.req(tool(Self.rebuilt)))
        #expect(verdict.action == .deny && verdict.source == .modeDefault(.silentDeny))
        #expect(verdict.reason.hasPrefix("The program changed since its rule was made."))
        #expect(!engine.evaluate(Fx.req(Fx.slack)).reason.contains("changed"))
    }

    @Test func refsSavedBeforePinningMatchAnyBuild() throws {
        var object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(tool(Self.built).ref())) as? [String: Any])
        object["pinnedHash"] = nil
        let old = try JSONDecoder().decode(AppRef.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(old.pinnedHash == nil && old.matches(tool(Self.rebuilt)))
    }

    @Test func tidyUpListsRulesWhoseProgramChangedOnDisk() {
        let rule = Fx.rule(.allow, app: .app(tool(Self.built).ref()))
        let changed = RuleAnalyzer.suggestions(rules: [rule], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true }, codeHashes: { _ in [Self.rebuilt] })
        #expect(changed.map(\.kind) == [.programChanged])
        #expect(RuleAnalyzer.suggestions(rules: [rule], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true }, codeHashes: { _ in [Self.built] }).isEmpty)
    }

    @Test func aRuleForOneBuildDoesNotCoverOneForAnother() {
        let first = Fx.rule(.allow, app: .app(tool(Self.built).ref()))
        let second = Fx.rule(.allow, app: .app(tool(Self.rebuilt).ref()), server: .domain("example.com"))
        #expect(!RuleAnalyzer.covers(first, second))
    }

    private func curl(_ hash: String, kind: CodeSigning.Kind = .appleSystem, path: String = "/usr/bin/curl") -> AppIdentity {
        AppIdentity(name: "curl", path: path, signing: CodeSigning(kind: kind, cdhash: hash, identifier: "com.apple.curl"))
    }

    @Test func applesProgramOnTheSystemVolumeKeepsItsRulesAcrossAMacOSUpdate() {
        var pinned = curl(Self.built).ref()
        #expect(pinned.identifyBy == .path && pinned.pinnedHash == nil)
        pinned.pinnedHash = Self.built
        #expect(pinned.matches(curl(Self.rebuilt)) && !pinned.isChangedProgram(curl(Self.rebuilt)))
        let rule = Fx.rule(.allow, app: .app(pinned))
        #expect(RuleAnalyzer.suggestions(rules: [rule], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true },
                                         codeHashes: { _ in [Self.rebuilt] }).isEmpty)
    }

    @Test func onlyApplesSignatureInASealedFolderSkipsThePin() {
        var pinned = curl(Self.built).ref()
        pinned.pinnedHash = Self.built
        #expect(!pinned.matches(curl(Self.rebuilt, kind: .adHoc)))
        var local = curl(Self.built, path: "/usr/local/bin/curl").ref()
        #expect(local.pinnedHash == Self.built)
        local.pinnedHash = Self.built
        #expect(!local.matches(curl(Self.rebuilt, path: "/usr/local/bin/curl")))
        #expect(!SealedSystemPath.contains("/usr/../Users/me/curl") && SealedSystemPath.contains("/System/Library/x"))
        #expect(!SealedSystemPath.contains("/System/Volumes/Data/Users/me/curl"))
        #expect(!SealedSystemPath.contains("/usr//local/bin/x") && !SealedSystemPath.contains("/usr/./local/bin/x"))
        #expect(!SealedSystemPath.contains("/System/Library/Caches/x") && !SealedSystemPath.contains("/usr/libexec/cups/x"))
        #expect(SealedSystemPath.contains("/usr/libexec/cupsd-helper") && !SealedSystemPath.contains("/usr"))
    }

    @Test func applesProgramsUpdatedWithSafariKeepTheirRules() {
        let agent = "/System/Volumes/Preboot/Cryptexes/App/usr/libexec/PasswordBreachAgent"
        for path in [agent, "/Library/Apple/System/Library/PrivateFrameworks/MobileDevice.framework/Versions/A/Resources/usbmuxd"] {
            #expect(curl(Self.built, path: path).ref().pinnedHash == nil)
            var pinned = curl(Self.built, path: path).ref()
            pinned.pinnedHash = Self.built
            #expect(pinned.matches(curl(Self.rebuilt, path: path)) && !pinned.isChangedProgram(curl(Self.rebuilt, path: path)))
            #expect(!pinned.matches(curl(Self.rebuilt, kind: .adHoc, path: path)) && !pinned.matches(curl(Self.rebuilt, kind: .developerID, path: path)))
        }
        for path in ["/System/Volumes/Preboot/Cryptexes/Incoming/x", "/System/Volumes/Preboot/Cryptexes/Apps/x", "/System/Volumes/Preboot/x",
                     "/System/Volumes/Preboot/Cryptexes/App", "/System/Volumes/Preboot/Cryptexes/App/../Incoming/x", "/Library/Apples/x", "/Library/x"] {
            #expect(!SealedSystemPath.contains(path), "\(path)")
        }
    }

    @Test func codeHashesAreReadFromTheKernelAndFromFiles() throws {
        let running = try #require(AppIdentityResolver.runningCodeHash(pid: getpid()))
        #expect(running.count == 40 && running.allSatisfy(\.isHexDigit))
        let file = try #require(AppIdentityResolver.codeHash(executablePath: "/usr/bin/true"))
        #expect(file.count == 40)
        #expect(AppIdentityResolver.codeHash(executablePath: "/nonexistent/engf-test") == nil)
        #expect(AppIdentityResolver().runningIdentity(pid: getpid())?.signing.cdhash == running)
    }
}

@Suite("Pause") struct PauseTests {
    @Test func aPauseAllowsEverythingUntilItEnds() {
        let deny = Fx.rule(.deny)
        let until = Fx.t0.addingTimeInterval(900)
        var config = RuleEngine.Configuration(rules: [deny], groups: [Fx.group], blocklists: [Fx.blocklist(["*.slack.com"])], mode: .silentDeny)
        config.pause = FilterPause(until: until, bootTime: Fx.t0.addingTimeInterval(-3600))
        let engine = RuleEngine(config)
        let paused = engine.evaluate(Fx.req(), now: Fx.t0)
        #expect(paused.action == .allow && paused.source == .paused)
        #expect(engine.evaluate(Fx.req(), now: until).action == .deny)
    }

    @Test func aPauseUntilRestartEndsWithTheBootItBeganIn() {
        let boot = Fx.t0.addingTimeInterval(-3600)
        let pause = FilterPause(until: nil, bootTime: boot)
        #expect(pause.isActive(at: .distantFuture))
        #expect(pause.isCurrent(at: Fx.t0, boot: boot.addingTimeInterval(0.5)))
        #expect(!pause.isCurrent(at: Fx.t0, boot: boot.addingTimeInterval(600)))
        #expect(!FilterPause(until: Fx.t0, bootTime: boot).isCurrent(at: Fx.t0, boot: boot))
    }

    @Test func theFilterSwitchStillComesFirst() {
        var config = RuleEngine.Configuration(groups: [Fx.group], filterEnabled: false)
        config.pause = FilterPause(until: nil)
        #expect(RuleEngine(config).evaluate(Fx.req()).source == .filterDisabled)
    }

    @Test func pauseTravelsWithTheConfiguration() throws {
        var config = RuleEngine.Configuration(groups: [Fx.group])
        let before = config.fingerprint
        config.pause = FilterPause(until: Fx.t0, bootTime: Fx.t0.addingTimeInterval(-60))
        #expect(config.fingerprint != before)
        let decoded = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(config))
        #expect(decoded.pause == config.pause)
        var object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(config)) as? [String: Any])
        object["pause"] = nil
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONSerialization.data(withJSONObject: object)).pause == nil)
    }

    @Test func bootTimeIsInThePastAndStable() {
        let boot = SystemBoot.time()
        #expect(boot < Date() && abs(SystemBoot.time().timeIntervalSince(boot)) < 1)
        #expect(FilterPause(until: nil, bootTime: boot).isSameBoot(SystemBoot.time()))
    }
}
