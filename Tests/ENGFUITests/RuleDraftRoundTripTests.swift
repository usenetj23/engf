import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rule draft opens and builds the rule it was made from") struct RuleDraftRoundTripTests {
    private func rule(_ condition: RuleCondition, lifetime: RuleLifetime = .forever) -> Rule {
        var rule = Rule(action: .deny, condition: condition, groupID: UUID())
        rule.lifetime = lifetime
        return rule
    }

    @Test func serverPortAndInterfaceOpenAsTheirFields() {
        let draft = RuleDraft(rule: rule(RuleCondition(server: .domain("example.com"), port: .range(1000, 2000),
                                                       interface: .named("en5"))))
        #expect(draft.serverKind == .domain && draft.serverText == "example.com")
        #expect(draft.portKind == .range && draft.portText == "1000" && draft.portEndText == "2000")
        #expect(draft.interfaceKind == .named && draft.interfaceName == "en5" && draft.interfaceType == .wifi)
    }

    @Test(arguments: [
        RuleCondition(server: .host("api.example.com"), port: .single(443), transport: .tcp),
        RuleCondition(server: .cidr(CIDR("10.0.0.0/8")!), interface: .kind(.ethernet)),
        RuleCondition(direction: .incoming, geo: .except(["DE"])),
    ])
    func anUnchangedDraftBuildsTheSameCondition(condition: RuleCondition) throws {
        let original = rule(condition)
        #expect(try RuleDraft(rule: original).build().get().condition == original.condition)
    }

    @Test func aRuleWithoutAnEndOffersTomorrow() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        let draft = RuleDraft(rule: rule(RuleCondition()), now: now)
        #expect(draft.lifetime == .forever)
        #expect(draft.untilDate == now.addingTimeInterval(86_400))
    }

    @Test func errorsArriveInTheOrderOfTheParts() {
        var draft = RuleDraft(rule: rule(RuleCondition()))
        draft.appKind = .app
        draft.serverKind = .domain
        draft.portKind = .single
        draft.portText = "70000"
        draft.interfaceKind = .named
        guard case .failure(let errors) = draft.build() else {
            Issue.record("The draft should not build")
            return
        }
        let messages = errors.messages
        #expect(messages == ["Choose an application.", "Enter a domain, for example slack.com.", "Enter a port from 1 to 65535.",
                             "Enter an interface name, for example en0."])
    }

    @Test func portsAreWholeNumbersFromOneUp() {
        #expect(RuleDraft.parsePort(" 443 ") == 443)
        #expect(RuleDraft.parsePort("0") == nil)
        #expect(RuleDraft.parsePort("65536") == nil)
        #expect(RuleDraft.parsePort("4a") == nil)
    }

    @Test func thePathHashIsReadOncePerPath() {
        var draft = RuleDraft(rule: rule(RuleCondition()))
        var reads: [String] = []
        draft.codeHash = { path in reads.append(path); return "hash-\(path)" }
        #expect(draft.pathHash("/a") == "hash-/a")
        #expect(draft.pathHash("/a") == "hash-/a")
        #expect(draft.pathHash("/b") == "hash-/b")
        #expect(reads == ["/a", "/b"])
    }

    private func toolDraft(pinned: String? = nil, action: RuleAction = .deny) -> RuleDraft {
        let tool = AppRef(name: "tool", path: "/usr/local/bin/tool", identifyBy: .path, pinnedHash: pinned)
        var original = rule(RuleCondition(app: .app(tool)))
        original.action = action
        var draft = RuleDraft(rule: original)
        draft.codeHash = { _ in "NEW" }
        return draft
    }

    private func builtApp(_ draft: RuleDraft) throws -> AppRef {
        guard case .app(let ref) = try draft.build().get().condition.app else { throw DraftErrors(messages: ["no app"]) }
        return ref
    }

    @Test func byPathTheRuleIsPinnedToTheProgramThereNow() throws {
        var draft = toolDraft()
        #expect(draft.allowUpdatesAtPath)
        draft.allowUpdatesAtPath = false
        #expect(try builtApp(draft).pinnedHash == "NEW")
    }

    @Test func byPathWithUpdatesAllowedNothingIsPinned() throws {
        let draft = toolDraft(pinned: "OLD")
        #expect(!draft.allowUpdatesAtPath)
        var allowing = draft
        allowing.allowUpdatesAtPath = true
        #expect(try builtApp(allowing).pinnedHash == nil)
    }

    @Test func aPinnedBuildIsKept() throws {
        #expect(try builtApp(toolDraft(pinned: "OLD")).pinnedHash == "OLD")
    }

    @Test func anyVersionCannotAllowAProgramWithoutADeveloper() {
        var draft = toolDraft(action: .allow)
        draft.anyVersion = true
        guard case .failure(let errors) = draft.build() else {
            Issue.record("The draft should not build")
            return
        }
        #expect(errors.messages == ["Any version cannot allow a program without a developer signature. Use it to deny or ask."])
    }

    @Test func anExitConditionWithNoCountryIsAProblem() {
        var original = rule(RuleCondition())
        original.action = .allow
        original.exitCountry = ExitCountryRule(countries: ["DE"])
        var draft = RuleDraft(rule: original)
        draft.toggleExitCountry("DE")
        #expect(draft.exitCountries == [])
        guard case .failure(let errors) = draft.build() else {
            Issue.record("A rule with no exit country left should not build")
            return
        }
        #expect(errors.messages == ["Choose at least one country the exit address may be in."])
    }
}

@MainActor
@Suite("Application candidates") struct AppCandidateTests {
    @Test func oneEntryPerBundleElsePathElseName() {
        #expect(AppCandidate(name: "A", bundleID: "com.example.a", path: "/x", source: .running).id == "com.example.a")
        #expect(AppCandidate(name: "A", bundleID: nil, path: "/x", source: .running).id == "/x")
        #expect(AppCandidate(name: "A", bundleID: nil, path: nil, source: .running).id == "A")
    }

    @Test func aToolWithoutBundleIsIdentifiedByPath() {
        let tool = AppCandidate(name: "curl", bundleID: nil, path: "/usr/bin/curl", source: .chosen)
        let ref = tool.ref(identifyBy: .signature)
        #expect(ref.identifyBy == .path)
        #expect(ref.path == "/usr/bin/curl")
    }

    @Test func aSeenAppKeepsHowItWasIdentified() {
        let seen = AppRef(name: "Example", bundleID: "com.example.app", teamID: "TEAM123456", path: "/Applications/Example.app/x")
        let candidate = AppCandidate(ref: seen, source: .seen)
        let ref = candidate.ref()
        #expect(ref.identifyBy == seen.identifyBy)
        #expect(ref.teamID == "TEAM123456")
    }

    @Test func aPlainFileIsNoCandidateAndAToolHasNoBundle() throws {
        #expect(AppCatalog.candidate(forFileAt: URL(fileURLWithPath: "/etc/hosts")) == nil)
        let tool = try #require(AppCatalog.candidate(forFileAt: URL(fileURLWithPath: "/bin/ls")))
        #expect(tool.bundleID == nil)
        #expect(tool.path == "/bin/ls")
    }

    @Test func anAppWhoseFirstLetterGrowsInUpperCaseGetsATile() {
        #expect(AppRef(name: "ßtool").letter == "SS")
    }

    @Test func namesakesInTheAppPickerShowWhatTellsThemApart() {
        let system = AppCandidate(name: "curl", bundleID: nil, path: "/usr/bin/curl", source: .seen)
        let brewed = AppCandidate(name: "curl", bundleID: nil, path: "/opt/homebrew/bin/curl", source: .seen)
        let slack = AppCandidate(name: "Slack", bundleID: "com.example.chat", path: "/Applications/Chat.app/Contents/MacOS/Chat", source: .seen)
        let details = AppPickerPopover.details(of: [system, brewed, slack])
        #expect(details[system.id] == "/usr/bin/curl" && details[brewed.id] == "/opt/homebrew/bin/curl")
        #expect(details[slack.id] == "com.example.chat", "a name that is not repeated keeps its bundle identifier")
    }
}
