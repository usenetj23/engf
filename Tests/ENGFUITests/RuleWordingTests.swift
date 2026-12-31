import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("How the rule screens word and filter rules") struct RuleWordingTests {
    private func rule(_ action: RuleAction = .allow, _ condition: RuleCondition = RuleCondition(), lifetime: RuleLifetime = .forever) -> Rule {
        Rule(action: action, condition: condition, lifetime: lifetime, groupID: UUID())
    }

    private func row(_ rule: Rule, suggestion: RuleSuggestionKind? = nil, groupIsEnabled: Bool = true) -> RuleRow {
        RuleRow(rule: rule, groupName: "g", groupColor: .blue, groupIsEnabled: groupIsEnabled, appName: "", serverText: "",
                portText: "", lifetimeText: "", suggestion: suggestion)
    }

    @Test func portsAndProtocolsReadAsAPhrase() {
        #expect(RuleSentence.portPhrase(.any, .any) == "")
        #expect(RuleSentence.portPhrase(.any, .udp) == " over UDP")
        #expect(RuleSentence.portPhrase(.single(443), .any) == " on port 443")
        #expect(RuleSentence.portPhrase(.single(443), .tcp) == " on port 443 (TCP)")
        #expect(RuleSentence.portPhrase(.range(1000, 2000), .any) == " on ports 1000 to 2000")
        #expect(RuleSentence.portPhrase(.range(1000, 2000), .udp) == " on ports 1000 to 2000 (UDP)")
        #expect(RuleSentence.portPhrase(.group(UUID()), .tcp) == " on a port group (TCP)")
    }

    @Test func theSentenceNamesActionDirectionAndLifetime() {
        let deny = rule(.deny, RuleCondition(port: .single(22), transport: .tcp, direction: .incoming))
        #expect(RuleSentence.make(deny, appGroups: []) == "Deny any app to accept connections from any server on port 22 (TCP), from now on.")
        let ask = rule(.ask, RuleCondition(direction: .both), lifetime: .untilRestart)
        #expect(RuleSentence.make(ask, appGroups: []).hasPrefix("Ask me when any app wants to exchange connections with "))
        #expect(RuleSentence.make(ask, appGroups: []).hasSuffix(", until the next restart."))
    }

    @Test func aRuleThatBlocksUnlessAllowedSaysSo() {
        var strict = rule(.ask, RuleCondition(direction: .both))
        strict.blocksUnlessAllowed = true
        #expect(RuleSentence.make(strict, appGroups: []).hasSuffix(", blocked unless I allow, from now on."))
        #expect(!RuleSentence.make(rule(.ask, RuleCondition(direction: .both)), appGroups: []).contains("unless I allow"))
    }

    @Test func anObjectAsServerIsNamedInTheSentence() {
        let m = AppModel.preview
        let object = HostGroup(name: "Updater", kind: .application)
        m.put(hostGroups: [object])
        let deny = rule(.deny, RuleCondition(server: .group(object.id), direction: .outgoing))
        #expect(RuleSentence.make(deny, appGroups: [], serverText: m.serverText)
                == "Deny any app to connect to Updater (own application), from now on.")
        #expect(RuleSentence.make(deny, appGroups: []).contains("a host group"), "without names the core's phrase stays")
    }

    @Test func aMissingAppGroupIsNamedAsMissing() {
        let missing = AppMatcher.group(UUID())
        #expect(RuleText.appName(missing, appGroups: []) == "Missing app group")
        #expect(RuleText.identity(missing, appGroups: []) == "The application group no longer exists")
        #expect(RuleText.identity(.any, appGroups: []) == "Applies to every application")
    }

    @Test func countsAgreeWithTheirNoun() {
        #expect(SidebarGroupPrompt.deletionMessage(ruleCount: 1) == "This also deletes its 1 rule. This can't be undone.")
        #expect(SidebarGroupPrompt.deletionMessage(ruleCount: 3) == "This also deletes its 3 rules. This can't be undone.")
    }

    @Test func theTidyUpSummaryCountsEachKind() {
        let summary = RulesScreen.suggestionSummary([UUID(): .redundant, UUID(): .unused, UUID(): .unused])
        #expect(summary == "3 suggestions: 1 redundant rule, 2 rules unused. Nothing changes until you decide.")
        #expect(RulesScreen.suggestionSummary([UUID(): .appMissing])
                == "1 suggestion: 1 rule for an app that is no longer installed. Nothing changes until you decide.")
    }

    @Test func theActionFilterKeepsOneActionOrAll() {
        #expect(ActionFilter.allCases.map(\.title) == ["All", "Allow", "Deny", "Ask"])
        #expect(RuleAction.allCases.allSatisfy(ActionFilter.all.accepts))
        #expect(ActionFilter.deny.accepts(.deny) && !ActionFilter.deny.accepts(.allow) && !ActionFilter.ask.accepts(.pass))
    }

    @Test func quickFiltersKeepRowsInTheirState() {
        let timed = row(rule(lifetime: .untilQuit))
        let off = row(rule(), groupIsEnabled: false)
        let flagged = row(rule(), suggestion: .unused)
        #expect(QuickFilter.temporary.keeps(timed) && !QuickFilter.temporary.keeps(off))
        #expect(QuickFilter.disabled.keeps(off) && !QuickFilter.disabled.keeps(timed))
        #expect(QuickFilter.suggestions.keeps(flagged) && !QuickFilter.suggestions.keeps(off))
        #expect([timed, off, flagged].allSatisfy(QuickFilter.none.keeps))
    }

    @Test func interfacesAreNamedForPeople() {
        #expect(NetworkInterface.Kind.allKinds.map(\.displayTitle) == ["Wi-Fi", "Ethernet", "VPN", "Loopback", "Other"])
        #expect(InterfaceMatcher.any.displayTitle == "Any interface")
        #expect(InterfaceMatcher.named("en0").displayTitle == "en0")
    }
}
