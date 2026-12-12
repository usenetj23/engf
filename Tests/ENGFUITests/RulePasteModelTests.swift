import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor struct RulePasteModelTests {
    private func model() -> (AppModel, group: RuleGroup, first: Rule, last: Rule) {
        let m = AppModel.preview
        let group = RuleGroup(name: "My Rules")
        m.groups = [group]
        let first = Rule(action: .allow, condition: RuleCondition(port: .single(22)), groupID: group.id)
        let last = Rule(action: .deny, condition: RuleCondition(direction: .both), groupID: group.id)
        m.rules = [first, last]
        return (m, group, first, last)
    }

    private func pasted(_ ports: [UInt16]) -> [Rule] {
        ports.map { Rule(action: .deny, condition: RuleCondition(port: .single($0)), groupID: UUID()) }
    }

    @Test func rulesAlreadyHereAreNotAddedTwice() {
        let (m, group, _, _) = model()
        let added = m.pasteRules(pasted([80, 80, 81]), anchor: nil)
        #expect(added.map(\.condition.port) == [.single(80), .single(81)])
        #expect(added.allSatisfy { $0.groupID == group.id })
        #expect(m.pasteRules(pasted([80]), anchor: nil).isEmpty && m.rules.count == 4)
    }

    @Test(arguments: [true, false]) func aSelectedSeparatorTakesThemAtItsEnd(topToBottom: Bool) {
        let (m, _, first, _) = model()
        m.setTopToBottom(topToBottom)
        let separator = m.addSeparator(name: "Mine", color: .red)
        m.assign([first.id], toSeparator: separator.id)
        let added = m.pasteRules(pasted([80, 81]), anchor: separator.id).map(\.id)
        #expect(added.allSatisfy { m.section($0) == separator.id })
        if let order = m.evaluationOrder {
            #expect(order.filter { m.section($0) == separator.id } == [first.id] + added)
        }
    }

    @Test func aSelectedRuleTakesThemAboveItInTheOrderPasted() {
        let (m, _, first, last) = model()
        m.setTopToBottom(true)
        let added = m.pasteRules(pasted([80, 81, 82]), anchor: last.id).map(\.id)
        #expect(m.evaluationOrder == [first.id] + added + [last.id])
    }

    @Test func aNamedGroupIsKeptAndADifferentLifetimeIsADifferentRule() {
        let (m, group, _, _) = model()
        let other = RuleGroup(name: "Other")
        m.groups = [group, other]
        var named = pasted([80])[0]
        named.groupID = other.id
        var temporary = pasted([22])[0]
        temporary.action = .allow; temporary.lifetime = .untilRestart
        let added = m.pasteRules([named, temporary], anchor: nil)
        #expect(added.map(\.groupID) == [other.id, group.id])
    }

    @Test func oneInvalidRuleAddsNone() {
        let (m, group, _, _) = model()
        let bad = Rule(action: .allow, condition: RuleCondition(port: .range(9, 1)), groupID: group.id)
        #expect(m.pasteRules(pasted([80]) + [bad], anchor: nil).isEmpty)
        #expect(m.rules.count == 2)
    }
}
