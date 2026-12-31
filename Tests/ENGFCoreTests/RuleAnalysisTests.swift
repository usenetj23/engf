import Foundation
import Testing
@testable import ENGFCore

@Suite("Rust rule analysis") struct RuleAnalysisTests {
    private typealias Base = RuleIndexFixture
    private typealias Seeded = RuleIndexFixture.Seeded

    private static let cellar = "/opt/homebrew/Cellar/node/"
    private static let references: [AppRef] = [
        Fx.slack.ref(), Fx.slack.ref(), Fx.slack.ref(by: .path), Fx.safari.ref(),
        AppRef(name: "Slack", bundleID: "com.tinyspeck.slackmacgap"),
        AppRef(name: "node", path: cellar + "*/bin/node", identifyBy: .path), AppRef(name: "node", teamID: Base.teams[0], path: cellar + "*/bin/node", identifyBy: .path),
        AppRef(name: "node", path: cellar + "22.1.0/bin/node", identifyBy: .path), AppRef(name: "node", teamID: Base.teams[0], path: cellar + "22.1.0/bin/node", identifyBy: .path),
        AppRef(name: "node", path: cellar + "22.1.0/bin/node", identifyBy: .path, pinnedHash: "old"), AppRef(name: "node", teamID: Base.teams[0], path: cellar + "22.2.0/bin/node", identifyBy: .path, pinnedHash: "old"),
        AppRef(name: "Zażółć", path: "/Applications/Zażółć.app/x", identifyBy: .path), AppRef(name: "Zażółć", path: "/Applications/Za\u{17c}\u{f3}\u{142}c\u{301}.app/x", identifyBy: .path),
        AppRef(name: "ping", path: "/sbin/ping", identifyBy: .path), AppRef(name: "Nameless"), AppRef(name: "Nameless"), AppRef(name: "Missing", bundleID: "missing"),
        AppRef(name: "Own", bundleID: "com.own", teamID: Base.teams[1]),
    ]

    private static func app(_ r: inout Seeded) -> AppMatcher {
        switch r.pick(14) {
        case 0, 1, 2: .any
        case 3: .group([Base.appGroup.id, Base.taggedGroup.id, UUID()][r.pick(3)])
        case 4: .tag(["web", "chat"][r.pick(2)])
        case 5: .appleServices
        case 6, 7: .developer(DeveloperRef(teamID: Base.teams[r.pick(2)], name: "Dev\(r.pick(2))"))
        default: .app(references[r.pick(references.count)])
        }
    }

    private static func server(_ r: inout Seeded) -> ServerMatcher {
        switch r.pick(15) {
        case 0, 1, 2: .any
        case 3, 4, 5, 6: .host(["api.example.net", "api.example.net", "API.Example.net", "api.example.net.", "example.net", "10.1.2.3", "tracker.example.net", "krako\u{301}w.pl", "kraków.pl"][r.pick(9)])
        case 7, 8, 9: .domain(["example.net", "Example.net.", "api.example.net", "net", "", "kraków.pl"][r.pick(6)])
        case 10, 11: .cidr(CIDR(["10.0.0.0/8", "10.1.0.0/16", "10.1.2.3", "0.0.0.0/0", "2001:db8::/32", "::/0", "2001:db8::1"][r.pick(7)])!)
        case 12: .network([.localNetwork, .onLink][r.pick(2)])
        case 13: [.group(Base.hostGroup.id), .regex("a.*")][r.pick(2)]
        default: .unsupported(kind: "later", value: nil)
        }
    }

    private static func rule(_ r: inout Seeded) -> Rule {
        let ports: [PortMatcher] = [.any, .any, .any, .single(443), .single(80), .range(1, 500), .range(500, 1), .range(400, 450), .group(Base.ownApp.id)]
        var rule = Fx.rule([.allow, .allow, .allow, .deny, .ask, .pass][r.pick(6)], app: app(&r), server: server(&r), port: ports[r.pick(ports.count)],
                           transport: [.any, .any, .any, .tcp, .udp][r.pick(5)], direction: [.outgoing, .outgoing, .outgoing, .incoming, .both][r.pick(5)],
                           enabled: r.pick(12) != 0, created: Fx.t0.addingTimeInterval(Double(r.pick(3))), group: Base.groups[[0, 0, 0, 0, 1, 2][r.pick(6)]])
        if r.pick(15) == 0 { rule.condition.geo = [.countries(["PL"]), .countries([]), .except(["PL"])][r.pick(3)] }
        if r.pick(15) == 0 { rule.condition.interface = [.kind(.wifi), .named("en0")][r.pick(2)] }
        if r.pick(20) == 0 { rule.condition.owner = [.system, .user(501)][r.pick(2)] }
        if r.pick(20) == 0 { rule.condition.verifiedOnly = true }
        if r.pick(20) == 0 { rule.condition.script = ScriptRef(path: "/a.py", sha256: ["aa", "bb"][r.pick(2)], stamp: "1") }
        if r.pick(20) == 0 { rule.condition.via = references[r.pick(3)]; rule.condition.viaAnyDepth = r.pick(2) == 0 ? true : nil }
        if r.pick(20) == 0 { rule.condition.whileInterface = r.pick(2) == 0 ? .active(.vpn) : .inactive(.vpn) }
        if r.pick(6) == 0 { rule.lifetime = [.untilQuit, .untilRestart, .untilLogout, .until(Fx.t0), .until(Fx.t0.addingTimeInterval(60)), .until(Fx.t0.addingTimeInterval(90))][r.pick(6)] }
        if r.pick(15) == 0 { rule.scheduleID = Base.schedule.id; rule.scheduledAction = [nil, .allow, .deny][r.pick(3)] }
        if r.pick(25) == 0 { rule.sectionScheduleID = Base.schedule.id }
        if r.pick(5) == 0 { rule.isPriority = true }
        if r.pick(8) == 0 { rule.coversHelpers = r.pick(3) != 0 }
        if r.pick(25) == 0 { rule.vpn = .required }
        if r.pick(25) == 0 { rule.exitCountry = ExitCountryRule(countries: ["PL"]) }
        if r.pick(20) == 0 { rule.serviceClass = .background }
        if r.pick(20) == 0 { rule.extras = [RuleExtras(), RuleExtras(alert: true), RuleExtras(capture: true)][r.pick(3)] }
        if r.pick(25) == 0 { rule.exceptionForBlocklistID = UUID() }
        if r.pick(10) == 0 { rule.lastMatchedAt = Fx.t0.addingTimeInterval(-86_400 * [1, 30, 30.00001, 100][r.pick(4)]) }
        return rule
    }

    private static let sentences = ["The priority rule “", "More specific than “", "already decided the same way by “", "because deny wins a tie", "It overrides ", "before blocklists.",
                                    "above matches every connection", "this one decides what nothing above", "No other rule decides", "Applies when no more specific"]

    @Test func findsWhatSwiftFound() {
        var r = Seeded(state: 5), kinds = [RuleSuggestionKind: Int](), byList = 0, narrowed = (0, 0), sentences = Set<String>()
        let lists = [Fx.blocklist(["tracker.example.net", "*.example.net", "10.1.0.0/16", "10.1.2.3"], name: "One"), Fx.blocklist(["api.example.net", "kraków.pl"], name: "Two")]
        let groups = [Base.appGroup, Base.taggedGroup]
        for round in 0..<6_000 {
            let rules = (0..<(2 + r.pick(round % 50 == 0 ? 60 : 9))).map { _ in Self.rule(&r) }
            let blocked = BlocklistIndex(lists: r.pick(2) == 0 ? [] : lists)
            let profiles = r.pick(3) == 0 ? [Profile(name: "A", enabledGroupIDs: [Base.groups[0].id]), Profile(name: "B", enabledGroupIDs: [Base.groups[0].id, Base.groups[1].id])] : []
            let order = r.pick(2) == 0 ? nil : (rules.map(\.id) + lists.map(\.id)).filter { _ in r.pick(15) != 0 }.shuffled(using: &r)
            let installed: (AppRef) -> Bool = { $0.bundleID != "missing" }, hashes: (String) -> Set<String>? = { $0.contains("22.1.0") ? ["new"] : nil }
            let days = [0, 30, 90][r.pick(3)]
            let expected = ReferenceRuleAnalyzer.suggestions(rules: rules, groups: Base.groups, profiles: profiles, blocked: blocked, now: Fx.t0, appInstalled: installed,
                                                             codeHashes: hashes, order: order, appGroups: groups, unusedAfterDays: days)
            let found = RuleAnalyzer.suggestions(rules: rules, groups: Base.groups, profiles: profiles, blocked: blocked, now: Fx.t0, appInstalled: installed,
                                                 codeHashes: hashes, order: order, appGroups: groups, unusedAfterDays: days)
            func isNarrowed(_ s: RuleSuggestion) -> Bool { [.redundant, .idlePriority, .unreachable].contains(s.kind) }
            let old = Set(expected.map(\.ruleID)), stays = Set(found.filter { isNarrowed($0) }.map(\.ruleID))
            let isSame = found.filter { !isNarrowed($0) && $0.kind != .noIdentityCheck } == expected.filter { !isNarrowed($0) && $0.kind != .noIdentityCheck }
            if !isSame || !stays.isSubset(of: old) { Issue.record("\(rules)\nSwift: \(expected)\nRust: \(found)"); return }
            narrowed.0 += expected.count { isNarrowed($0) }; narrowed.1 += stays.count
            for suggestion in found {
                kinds[suggestion.kind, default: 0] += 1
                if let cover = suggestion.coveredBy, lists.contains(where: { $0.id == cover }) { byList += 1 }
            }
            if let order {
                let expected = ReferenceRuleAnalyzer.unreachable(rules: rules, groups: Base.groups, profiles: profiles, blocked: blocked, order: order, now: Fx.t0, appGroups: groups)
                #expect(RuleAnalyzer.unreachable(rules: rules, groups: Base.groups, profiles: profiles, blocked: blocked, order: order, now: Fx.t0, appGroups: groups) == expected)
            }
            for broad in rules.prefix(6) {
                for narrow in rules.prefix(6) {
                    let isSame = RuleAnalyzer.includes(broad, narrow) == ReferenceRuleAnalyzer.includes(broad, narrow)
                        && RuleAnalyzer.covers(broad, narrow) == ReferenceRuleAnalyzer.covers(broad, narrow)
                    if !isSame { Issue.record("\(broad)\n\(narrow)"); return }
                }
            }
            var changed = rules[0]
            changed.condition.server = .host("api.example.net")
            for rule in [rules[1], changed, Self.rule(&r)] {
                let expected = ReferenceRuleAnalyzer.explanation(for: rule, in: rules, groups: Base.groups, appGroups: groups, profiles: profiles, blocked: blocked,
                                                                 appInstalled: installed, order: order)
                let text = RuleAnalyzer.explanation(for: rule, in: rules, groups: Base.groups, appGroups: groups, profiles: profiles, blocked: blocked,
                                                    appInstalled: installed, order: order)
                if text != expected, !expected.contains(Self.sentences[2]) { Issue.record("\(rule)\nSwift: \(expected)\nRust: \(text)"); return }
                sentences.formUnion(Self.sentences.filter(expected.contains))
            }
        }
        for kind in [RuleSuggestionKind.redundant, .unreachable, .appMissing, .unused, .programChanged, .noIdentityCheck, .idlePriority] {
            #expect(kinds[kind, default: 0] > 20, "\(kind)")
        }
        #expect(byList > 50)
        #expect(narrowed.1 * 4 > narrowed.0, "\(narrowed)")
        #expect(sentences.count == Self.sentences.count)
    }
}
