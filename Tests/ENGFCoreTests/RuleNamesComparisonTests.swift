import Foundation
import Testing
@testable import ENGFCore

@Suite("Names for DNS in the library as in Swift") struct RuleNamesComparisonTests {
    private func reference(_ rules: [Rule], now: Date) -> (denied: Set<String>, spared: Set<String>) {
        var allowed: [String] = [], denied: [String] = []
        for rule in rules where rule.isEnabled && !rule.lifetime.isExpired(at: now) {
            switch (rule.action, rule.condition.server) {
            case (let action, .domain(let name)) where action == .allow || rule.scheduledAction == .allow,
                 (let action, .host(let name)) where action == .allow || rule.scheduledAction == .allow:
                allowed.append(DomainName.normalize(name))
            case (.deny, .domain(let name)) where rule.condition == RuleCondition(server: rule.condition.server, direction: rule.condition.direction)
                && rule.scheduleID == nil && rule.sectionScheduleID == nil:
                denied.append(DomainName.normalize(name))
            default: break
            }
        }
        var spared = Set<String>()
        for name in allowed {
            var labels = name.split(separator: ".")
            while !labels.isEmpty {
                spared.insert(labels.joined(separator: "."))
                labels.removeFirst()
            }
        }
        return (Set(denied).subtracting(spared), spared)
    }

    @Test func theSameNamesAreBlockedAndSpared() {
        let names = ["example", "a.example", "b.a.example", "A.Example.", "c.example", "..", "café.example", "x.c.example"], now = Date()
        var sizes = Set<Bool>()
        for _ in 0..<5_000 {
            let rules = (0..<Int.random(in: 0...6)).map { _ -> Rule in
                func one(_ of: Int) -> Bool { Int.random(in: 0..<of) == 0 }
                let name = names.randomElement()!
                var condition = RuleCondition(server: one(4) ? .host(name) : one(6) ? .any : .domain(name), direction: one(2) ? .outgoing : .both)
                if one(5) { condition.port = .single(443) }
                var rule = Rule(action: [.deny, .deny, .deny, .allow, .ask].randomElement()!, condition: condition, groupID: UUID())
                rule.isEnabled = !one(6)
                if one(6) { rule.lifetime = .until(now.addingTimeInterval(one(2) ? 60 : -60)) }
                if one(6) { rule.scheduleID = UUID(); rule.scheduledAction = [.allow, .deny].randomElement()! }
                if one(8) { rule.sectionScheduleID = UUID() }
                return rule
            }
            let new = RuleNames(rules, now: now), old = reference(rules, now: now)
            #expect(new.denied == old.denied && new.spared == old.spared)
            sizes.insert(!old.denied.isEmpty && !old.spared.isEmpty)
        }
        #expect(sizes.count == 2)
    }
}
