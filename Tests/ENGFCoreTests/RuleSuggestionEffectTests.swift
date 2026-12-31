import Foundation
import Testing
@testable import ENGFCore

@Suite("Tidy Up changes no decision") struct RuleSuggestionEffectTests {
    private typealias Seeded = RuleIndexFixture.Seeded

    private static let team = "ABCDE12345"
    private static let editor = AppIdentity(name: "Editor", bundleID: "com.editor", path: "/Applications/Editor.app/Contents/MacOS/Editor", signing: .developer("Dev", team: team))
    private static let tool = AppIdentity(name: "tool", bundleID: "com.tool", path: "/Applications/Editor.app/Contents/Resources/tool",
                                          signing: .developer("Other", team: "ZZZZZ99999"), containerBundleID: "com.editor")
    private static let stranger = AppIdentity(name: "Editor", bundleID: "com.editor", path: "/tmp/Editor", signing: .adHoc)
    private static let helped: AppIdentity = {
        var program = Fx.node
        program.responsible = ResponsibleApp(name: "Editor", bundleID: "com.editor", path: editor.path, signing: editor.signing)
        return program
    }()
    private static let programs = [editor, editor, tool, tool, stranger, helped, Fx.safari, Fx.node]
    private static let hostGroup = HostGroup(name: "Servers", entries: ["10.1.0.0/16", "*.b.net", "x.a.b.net"])
    private static let ports = HostGroup(name: "Own", entries: ["*.b.net"], kind: .application, ports: ["443"])
    private static let appGroup = AppGroup(name: "Tools", members: [tool.ref(), editor.ref()])
    private static let schedule = Schedule(name: "Morning", weekdays: [1, 2, 3, 4, 5, 6, 7], windows: [.init(start: 0, end: 720)])

    private static func condition(_ r: inout Seeded) -> RuleCondition {
        let apps: [AppMatcher] = [.any, .any, .app(editor.ref()), .app(editor.ref()), .app(editor.ref()), .app(tool.ref()), .app(tool.ref()), .app(tool.ref(by: .path)),
                                  .app(AppRef(name: "Editor", bundleID: "com.editor")), .developer(DeveloperRef(teamID: team, name: "Dev")), .group(appGroup.id), .appleServices]
        let servers: [ServerMatcher] = [.any, .any, .any, .domain("b.net"), .domain("b.net"), .domain("a.b.net"), .domain("net"), .host("x.a.b.net"), .host("x.a.b.net"), .host("b.net"),
                                        .cidr(CIDR("10.1.0.0/16")!), .cidr(CIDR("10.1.2.3")!), .host("10.1.2.3"), .cidr(CIDR("10.0.0.0/8")!), .group(hostGroup.id), .group(ports.id),
                                        .regex(".*b[.]net"), .network(.localNetwork)]
        return RuleCondition(app: apps[r.pick(apps.count)], server: servers[r.pick(servers.count)], port: [.any, .any, .any, .single(443), .range(400, 500)][r.pick(5)],
                             transport: [.any, .any, .any, .tcp][r.pick(4)], direction: [.outgoing, .outgoing, .outgoing, .both, .incoming][r.pick(5)])
    }

    private static func rule(_ r: inout Seeded) -> Rule {
        var rule = Rule(action: [.allow, .allow, .deny, .deny, .ask, .pass][r.pick(6)], condition: condition(&r), isEnabled: r.pick(15) != 0,
                        createdAt: Fx.t0.addingTimeInterval(Double(r.pick(4) - 5)), groupID: Fx.group.id)
        if rule.action == .ask { rule.blocksUnlessAllowed = r.pick(2) == 0 }
        if r.pick(5) == 0 { rule.isPriority = true }
        if r.pick(8) == 0 { rule.coversHelpers = true }
        if r.pick(8) == 0 { rule.extras = RuleExtras(alert: true) }
        if r.pick(8) == 0 { rule.scheduleID = schedule.id; rule.scheduledAction = [nil, .allow, .deny][r.pick(3)] }
        if rule.action == .allow, r.pick(10) == 0 { rule.vpn = .required }
        return rule
    }

    private static let requests: [ConnectionRequest] = {
        var r = Seeded(state: 77)
        let servers: [(String?, String)] = [("x.a.b.net", "203.0.113.5"), ("y.a.b.net", "203.0.113.6"), ("b.net", "10.1.2.3"), ("c.net", "10.1.2.3"), ("x.a.b.net", "10.1.2.3"),
                                            (nil, "10.1.2.3"), (nil, "10.2.0.1"), (nil, "203.0.113.5"), ("listed.org", "10.1.2.3"), ("w.b.net", "198.51.100.7")]
        return programs.flatMap { program in
            servers.map { host, ip in
                let isIncoming = r.pick(5) == 0
                return ConnectionRequest(app: program, host: isIncoming ? nil : host, ip: ip, port: [443, 443, 450, 80][r.pick(4)], transport: r.pick(4) == 0 ? .udp : .tcp,
                                         direction: isIncoming ? .incoming : .outgoing, onLocalSubnet: r.pick(4) == 0, localPort: isIncoming ? 443 : nil)
            }
        }
    }()

    private struct Outcome: Equatable {
        let action: RuleAction, needsAllow: Bool, extras: RuleExtras?
    }

    private static func outcomes(_ configuration: RuleEngine.Configuration) -> [Outcome] {
        let engine = RuleEngine(configuration)
        return [Fx.t0, Fx.t0.addingTimeInterval(43_200)].flatMap { now in
            requests.map { request in
                let verdict = engine.evaluate(request, now: now)
                let extras = configuration.rules.first { $0.id == verdict.matchedRuleID }?.extras
                return Outcome(action: verdict.action, needsAllow: verdict.action == .ask && engine.requiresAllow(verdict), extras: extras?.isEmpty == false ? extras : nil)
            }
        }
    }

    private static func applying(_ suggestions: [RuleSuggestion], to configuration: RuleEngine.Configuration) -> RuleEngine.Configuration {
        let gone = Set(suggestions.filter { $0.kind != .idlePriority }.map(\.ruleID)), ordinary = Set(suggestions.filter { $0.kind == .idlePriority }.map(\.ruleID))
        var changed = configuration
        changed.rules = configuration.rules.filter { !gone.contains($0.id) }.map { rule in
            var rule = rule
            if ordinary.contains(rule.id) { rule.isPriority = false }
            return rule
        }
        return changed
    }

    private static func suggestions(_ c: RuleEngine.Configuration) -> [RuleSuggestion] {
        RuleAnalyzer.suggestions(rules: c.rules, groups: c.groups, blocked: BlocklistIndex(lists: c.blocklists), followsAliases: c.blocklistsFollowAliases, now: Fx.t0,
                                 appInstalled: { _ in true }, codeHashes: { _ in nil }, order: c.order, appGroups: c.appGroups)
            .filter { [.redundant, .unreachable, .idlePriority].contains($0.kind) }
    }

    private static func configuration(_ rules: [Rule], lists: [Blocklist] = [], order: [UUID]? = nil) -> RuleEngine.Configuration {
        var c = RuleEngine.Configuration(rules: rules, groups: [Fx.group], blocklists: lists, appGroups: [appGroup], profile: nil, mode: .alert)
        (c.hostGroups, c.schedules, c.order) = ([hostGroup, ports], [schedule], order)
        return c
    }

    @Test(arguments: [false, true]) func whatIsSuggestedChangesNothing(topToBottom: Bool) {
        var r = Seeded(state: topToBottom ? 31 : 32), seen: [RuleSuggestionKind: Int] = [:]
        let lists = [Fx.blocklist(["*.b.net", "listed.org"]), Fx.blocklist(["10.1.0.0/16", "198.51.100.7"]), Fx.blocklist(["b.net", "10.1.2.3"])]
        for _ in 0..<(topToBottom ? 2_000 : 8_000) {
            let rules = (0..<(2 + r.pick(6))).map { _ in Self.rule(&r) }
            let used = r.pick(2) == 0 ? [] : [lists[r.pick(3)]]
            let c = Self.configuration(rules, lists: used, order: topToBottom ? (rules.map(\.id) + used.map(\.id)).shuffled(using: &r) : nil)
            let found = Self.suggestions(c)
            guard !found.isEmpty else { continue }
            let before = Self.outcomes(c)
            for part in found.map({ [$0] }) + [found.filter { $0.kind != .idlePriority }] {
                let after = Self.outcomes(Self.applying(part, to: c))
                if let place = before.indices.first(where: { before[$0] != after[$0] }) {
                    let shown = rules.map { "\($0.id.uuidString.prefix(4)) \($0.title(appGroups: c.appGroups)) \($0.condition) p\($0.isPriority) h\($0.coversHelpers == true) s\(String(describing: $0.scheduledAction)) \($0.scheduleID != nil) x\($0.extras != nil) v\($0.vpn != nil) on\($0.isEnabled) \($0.createdAt)" }
                    Issue.record("\(part.map { "\($0.kind) \($0.ruleID.uuidString.prefix(4)) by \($0.coveredBy?.uuidString.prefix(4) ?? "")" })\n\(shown.joined(separator: "\n"))\nlists \(used.map { $0.entries.map(\.value) })\norder \(c.order?.map { $0.uuidString.prefix(4) } ?? [])\n\(Self.requests[place % Self.requests.count])\n\(before[place]) -> \(after[place])")
                    return
                }
            }
            for finding in found { seen[finding.kind, default: 0] += 1 }
        }
        for kind in topToBottom ? [RuleSuggestionKind.unreachable] : [.redundant, .idlePriority] { #expect(seen[kind, default: 0] > 100, "\(seen)") }
    }


    private static func rule(_ action: RuleAction, _ app: AppMatcher, _ server: ServerMatcher, _ change: (inout Rule) -> Void = { _ in }) -> Rule {
        var rule = Fx.rule(action, app: app, server: server)
        change(&rule)
        return rule
    }

    private static let examples: [(name: String, rules: [Rule], lists: [Blocklist])] = {
        let named = AppMatcher.app(editor.ref()), inside = AppMatcher.app(tool.ref()), b = ServerMatcher.domain("b.net")
        return [
            ("tool", [rule(.deny, named, b), rule(.deny, named, .any), rule(.allow, inside, .domain("net"))], []),
            ("schedule", [rule(.deny, named, .host("x.b.net")), rule(.deny, named, .any), rule(.allow, named, b) { $0.scheduleID = schedule.id }], []),
            ("extra", [rule(.deny, named, .host("x.b.net")), rule(.deny, named, .any), rule(.allow, named, b) { $0.extras = RuleExtras(alert: true) }], []),
            ("group", [rule(.deny, named, b) { $0.isPriority = true }, rule(.allow, named, .group(hostGroup.id)) { $0.condition.port = .single(443) }], []),
            ("tool under a priority", [rule(.deny, named, b) { $0.isPriority = true }, rule(.deny, named, .any), rule(.allow, inside, .host("x.b.net"))], []),
            ("list", [rule(.ask, named, b), rule(.ask, named, .any)], [Fx.blocklist(["*.b.net"])]),
            ("list, incoming", [rule(.allow, named, .cidr(CIDR("10.1.0.0/16")!)) { $0.condition.direction = .incoming }, rule(.allow, named, .any) { $0.condition.direction = .incoming }],
             [Fx.blocklist(["10.1.0.0/16"])]),
            ("address of a name", [rule(.allow, named, .host("x.b.net")), rule(.allow, named, .any)], [Fx.blocklist(["10.1.0.0/16"])]),
            ("name of an address", [rule(.allow, named, .host("10.1.2.3")), rule(.allow, named, .any)], [Fx.blocklist(["x.b.net"])]),
            ("route", [rule(.allow, named, b) { $0.serviceClass = .background }, rule(.allow, named, .any)], []),
            ("no team", [rule(.deny, named, b), rule(.deny, .app(AppRef(name: "Editor", bundleID: "com.editor")), .any)], []),
        ]
    }()

    @Test func theFirstRuleOfEachExampleStays() {
        for example in Self.examples {
            let found = Self.suggestions(Self.configuration(example.rules, lists: example.lists))
            #expect(!found.contains { $0.ruleID == example.rules[0].id }, "\(example.name)")
        }
        for place in [0, 1, 2] {
            let rules = Array(Self.examples[place].rules.prefix(2))
            #expect(Self.suggestions(Self.configuration(rules)).map(\.ruleID) == [rules[0].id])
        }
    }

    @Test func aRuleWithAVPNBelowAListIsReached() {
        let list = Fx.blocklist(["x.b.net"])
        for (vpn, count) in [(nil, 1), (VPNPolicy.required, 0)] {
            let rule = Self.rule(.allow, .any, .host("x.b.net")) { $0.vpn = vpn }
            #expect(Self.suggestions(Self.configuration([rule], lists: [list], order: [list.id, rule.id])).count == count)
        }
    }
}
