import Foundation
import Testing
@testable import ENGFCore

@Suite("Folding in the library as in Swift") struct RuleFoldingComparisonTests {
    private let groups = [UUID(), UUID()]
    private let refs = [AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path), AppRef(name: "wget", path: "/opt/bin/wget", identifyBy: .path),
                        AppRef(name: "tool", path: "/opt/tool/versions/*/tool", identifyBy: .path), AppRef(name: "A", bundleID: "org.a", teamID: "TEAMA12345", identifyBy: .signature),
                        AppRef(name: "B", bundleID: "org.b", teamID: "TEAMB12345", identifyBy: .signature), AppRef(name: "C", bundleID: "org.a", identifyBy: .signature)]
    private let entries = ["a.example", "*.a.example", "x.a.example", "*.b.example", "b.example", "B.example.", "c.example", "10.0.0.0/8", "10.1.2.3", "8.8.8.0/24", "8.8.8.8",
                           "64:ff9b::808:808", "2001:db8::/32", "192.168.1.1-192.168.1.9", "not an entry"]

    private func server(_ lists: [HostGroup], own: UUID) -> ServerMatcher {
        switch Int.random(in: 0..<20) {
        case 0: .any
        case 1: .network(.localNetwork)
        case 2: .group(lists.randomElement()?.id ?? UUID())
        case 3: .group(UUID())
        case 4: .host("8.8.8.8")
        case 5: .host("B.Example")
        case 6...8: .group(own)
        default: HostGroup.matchers(for: entries.randomElement()!).first ?? .domain("d.example")
        }
    }

    private func rule(_ lists: inout [HostGroup], _ usual: AppRef) -> Rule {
        let id = UUID(), actions: [RuleAction] = [.allow, .allow, .allow, .allow, .allow, .allow, .deny, .deny, .ask, .pass], ports: [PortMatcher] = [.single(80), .any, .any, .range(1, 500)]
        let app: AppMatcher = Int.random(in: 0..<12) == 0 ? .any : .app(Int.random(in: 0..<4) > 0 ? usual : refs.randomElement()!)
        if Int.random(in: 0..<3) == 0 { lists.append(HostGroup(id: id, name: "Servers", entries: Array(Set((0..<Int.random(in: 1...3)).map { _ in entries.randomElement()! })))) }
        let condition = RuleCondition(app: app, server: server(lists, own: id), port: Int.random(in: 0..<4) > 0 ? .single(443) : ports.randomElement()!, transport: Int.random(in: 0..<6) > 0 ? .any : .tcp,
                                      direction: Int.random(in: 0..<12) == 0 ? .both : Int.random(in: 0..<12) == 0 ? .incoming : .outgoing)
        var rule = Rule(id: id, action: actions.randomElement()!, condition: condition, groupID: groups[Int.random(in: 0..<8) == 0 ? 1 : 0])
        if Int.random(in: 0..<30) == 0 { rule.isEnabled = false }
        if Int.random(in: 0..<30) == 0 { rule.name = "Mine" }
        if Int.random(in: 0..<30) == 0 { rule.coversHelpers = true }
        if Int.random(in: 0..<30) == 0 { rule.isPriority = true }
        if Int.random(in: 0..<30) == 0 { rule.scheduledAction = .deny }
        return rule
    }

    @Test func randomRulesFoldAlike() throws {
        var folded = 0, taken = 0, stopped = 0, hidden = 0
        for _ in 0..<4000 {
            var lists = [HostGroup(name: "Mine", entries: ["a.example", "8.8.8.8"])]
            let usual = refs.randomElement()!
            var rules = (0..<Int.random(in: 1...24)).map { _ in rule(&lists, usual) }
            let asked = Int.random(in: 0..<4) > 0 ? rule(&lists, usual) : rules.randomElement()!
            let blocklists = [UUID(), UUID()], order = (rules.map(\.id) + blocklists.prefix(Int.random(in: 0...2))).shuffled()
            if Bool.random() { rules.shuffle() }
            let ordered = Bool.random() ? order : nil, apart = Set(rules.map(\.id).filter { _ in Int.random(in: 0..<10) == 0 })
            let section: (Rule) -> UUID? = { apart.contains($0.id) ? blocklists[0] : nil }, isKept: (Rule) -> Bool = { $0.id == rules[0].id }
            let new = RuleFolding(rules: rules, order: ordered, blocklists: Set(blocklists), hostGroups: lists, section: section, isKept: isKept)
            let old = ReferenceRuleFolding(rules: rules, order: ordered, blocklists: Set(blocklists), hostGroups: lists, section: section, isKept: isKept)
            let folds = old.folds()
            #expect(new.folds() == folds)
            folded += folds.count
            for decider in [nil, rules.randomElement()?.id, UUID()] {
                let one = old.fold(taking: asked, decider: decider)
                #expect(new.fold(taking: asked, decider: decider) == one)
                taken += one == nil ? 0 : 1
            }
            for list in blocklists {
                let one = old.obstacle(to: asked, movingAbove: list, ignoring: apart)
                #expect(new.obstacle(to: asked, movingAbove: list, ignoring: apart)?.id == one?.id)
                stopped += one == nil ? 0 : 1
            }
            let named = Dictionary(lists.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            var blocker = asked
            if Int.random(in: 0..<8) > 0 { blocker.action = Bool.random() ? .deny : .ask }
            let hiding = Set(rules.filter { ReferenceRuleFolding.hides($0, blocker, in: named) }.map(\.id))
            #expect(RuleFolding.hiding(blocker, among: rules, in: lists) == hiding)
            hidden += hiding.count
        }
        #expect(folded > 100 && taken > 50 && stopped > 20 && hidden > 50, "\(folded) \(taken) \(stopped) \(hidden)")
    }
}
