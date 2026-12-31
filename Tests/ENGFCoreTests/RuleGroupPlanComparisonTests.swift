import Foundation
import Testing
@testable import ENGFCore

@Suite("The plan of a rule group in the library as in Swift") struct RuleGroupPlanComparisonTests {
    private func alike(_ rules: [Rule], _ known: Set<UUID>) -> [String] { rules.map { "\($0.condition) \($0.isEnabled) \(known.contains($0.id) ? $0.id.uuidString : "new")" } }

    private func conditions(_ count: Int) -> [RuleCondition] {
        (0..<count).map { index in
            let host = "h\(index).example"
            return index % 5 == 0 ? RuleCondition(server: .host(host), port: .single(443)) : RuleCondition(server: index % 2 == 0 ? .domain(host) : .host(host))
        }
    }

    @Test func randomUpdatesHaveOnePlan() throws {
        let now = Date(timeIntervalSinceReferenceDate: 800_000_000), group = UUID(), all = conditions(700)
        let file = try RuleFileImport.parse(Data(#"{"name":"F","rules":[{"action":"deny","process":"any","remote-hosts":["a.example"]}]}"#.utf8), takesLuLu: false)
        var content = try RuleGroupContent(file)
        for round in 0..<300 {
            let isLarge = round % 10 == 0, pool = isLarge ? all : Array(all.prefix(14))
            content.conditions = isLarge ? pool.filter { _ in Int.random(in: 0..<50) > 0 } : pool.filter { _ in Bool.random() }
            content.entries = BlocklistEntries(["h1.example", "x.example"].filter { _ in Bool.random() }.compactMap { BlocklistEntry($0) })
            var subscription = RuleGroupSubscription(groupID: group, url: URL(string: "https://rules.example/f.lsrules")!, updatedAt: now)
            subscription.listsPlainRules = Bool.random() ? true : nil
            var rules: [Rule] = [], placed = Set<UUID>()
            for condition in pool where Bool.random() {
                var rule = Rule(action: .deny, condition: condition, isEnabled: Int.random(in: 0..<4) > 0, groupID: group)
                subscription.items.append(.init(id: rule.id, condition: condition, isAbsent: Int.random(in: 0..<4) == 0 ? true : nil))
                if Int.random(in: 0..<8) == 0 { subscription.items.append(.init(id: UUID(), condition: condition)) }
                if Int.random(in: 0..<6) == 0 { rule.notes = "mine" }
                if Int.random(in: 0..<6) == 0 { rule.groupID = UUID() }
                if Int.random(in: 0..<5) == 0 { placed.insert(rule.id) }
                if Int.random(in: 0..<4) > 0 { rules.append(rule) }
            }
            let blocks = Int.random(in: 0..<4) > 0, inOrder = Int.random(in: 0..<3) == 0, known = Set(subscription.items.map(\.id))
            let new = RuleGroupPlan(content, for: subscription, rules: rules, listBlocks: blocks, placed: placed, inOrder: inOrder, now: now)
            let old = ReferenceRuleGroupPlan(content, for: subscription, rules: rules, listBlocks: blocks, placed: placed, inOrder: inOrder, now: now)
            #expect(alike(new.added, known) == alike(old.added, known) && new.removed == old.removed && new.moved == old.moved)
            #expect(new.listsPlainRules == old.listsPlainRules && new.leftOut == old.leftOut && new.entries == old.entries)
            #expect(new.items.map(\.condition) == old.items.map(\.condition) && new.items.map(\.isAbsent) == old.items.map(\.isAbsent))
            #expect(new.items.map { known.contains($0.id) ? $0.id : nil } == old.items.map { known.contains($0.id) ? $0.id : nil })
        }
    }
}
