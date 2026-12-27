import Foundation
import Testing
@testable import ENGFCore

enum RuleIndexFixture {
    struct Seeded: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 { state = state &* 6364136223846793005 &+ 1442695040888963407; return state }
        mutating func pick(_ count: Int) -> Int { Int(next() >> 33) % count }
    }

    static let groups = [RuleGroup(name: "Main"), RuleGroup(name: "Second"), RuleGroup(name: "Off", isEnabled: false)]
    static let schedule = Schedule(name: "Work hours", weekdays: [1, 2, 3, 4, 5, 6, 7], windows: [.init(start: 0, end: 720)])
    static let hostGroup = HostGroup(name: "Servers", entries: ["10.1.0.0/16", "*.example.org", "api.example.net"])
    static let ownApp = HostGroup(name: "Own", entries: ["198.51.100.0/24"], kind: .application, ports: ["443", "8000-8100"])
    static let appGroup = AppGroup(name: "Browsers", members: [AppRef(name: "Safari", bundleID: "com.apple.Safari")], tags: ["web"])
    static let taggedGroup = AppGroup(name: "Chat", members: [AppRef(name: "Slack", bundleID: "com.tinyspeck.slackmacgap")], scheduleID: schedule.id, tags: ["chat", "web"])

    static let teams = ["BQR82RBBHL", "ABCDE12345", "ZZZZZ99999"]
    static let apps: [AppIdentity] = {
        var list = [Fx.slack, Fx.safari, Fx.node]
        for n in 0..<24 {
            let developer = n % 3 != 2
            list.append(AppIdentity(name: "App\(n)", bundleID: n % 4 == 0 ? nil : "com.vendor\(n % 9).app\(n)",
                                    path: "/Applications/App\(n).app/Contents/MacOS/App\(n)",
                                    helperBundleID: n % 5 == 0 ? "com.vendor\(n % 9).helper" : nil,
                                    signing: developer ? .developer("Dev\(n % 3)", team: teams[n % 3]) : (n % 2 == 0 ? .apple : .adHoc),
                                    containerBundleID: n % 7 == 0 ? "com.vendor3.app3" : nil))
        }
        list.append(AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .apple))
        list.append(AppIdentity(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder", signing: .apple))
        var started = Fx.node
        started.responsible = ResponsibleApp(name: "Slack", bundleID: "com.tinyspeck.slackmacgap", path: Fx.slack.path, signing: Fx.slack.signing)
        list.append(started)
        return list
    }()

    static func appMatcher(_ r: inout Seeded) -> AppMatcher {
        switch r.pick(12) {
        case 0, 1: return .any
        case 2, 3, 4: let a = apps[r.pick(apps.count)]; return .app(a.ref(by: r.pick(3) == 0 ? .path : .signature))
        case 5: return .app(AppRef(name: "Ghost", bundleID: "com.nobody.ghost"))
        case 6: return .group(appGroup.id)
        case 7: return .tag(r.pick(2) == 0 ? "web" : "chat")
        case 8: return .appleServices
        case 9, 10: return .developer(DeveloperRef(teamID: teams[r.pick(teams.count)], name: "Dev"))
        default: return .app(AppRef(name: "Version", path: "/Applications/App\(r.pick(24)).app/Contents/MacOS/App1", identifyBy: .path))
        }
    }

    static func serverMatcher(_ r: inout Seeded) -> ServerMatcher {
        let domains = ["example.org", "slack.com", "co.uk", "a.example.org", "tracker.example.net"]
        switch r.pick(14) {
        case 0, 1, 2: return .any
        case 3, 4: return .host(["wss-primary.slack.com", "WWW.Example.NET.", "api.example.net", "h\(r.pick(500)).example.com"][r.pick(4)])
        case 5, 6: return .domain(domains[r.pick(domains.count)])
        case 7, 8:
            let length = [8, 12, 16, 24, 32][r.pick(5)]
            return .cidr(CIDR("10.\(r.pick(4)).\(r.pick(256)).\(r.pick(256))/\(length)")!)
        case 9:
            let length = [32, 48, 64, 128][r.pick(4)]
            return .cidr(CIDR("2001:db8:\(String(r.pick(4), radix: 16))::\(String(r.pick(50), radix: 16))/\(length)")!)
        case 10: return .group(r.pick(2) == 0 ? hostGroup.id : ownApp.id)
        case 11: return .network(r.pick(2) == 0 ? .localNetwork : .onLink)
        case 12: return .regex("^h[0-9]+\\.example\\.com$")
        default: return .domain("com")
        }
    }

    static func portMatcher(_ r: inout Seeded) -> PortMatcher {
        switch r.pick(8) {
        case 0, 1, 2, 3: return .any
        case 4, 5: return .single([443, 80, 53, 8080][r.pick(4)])
        case 6: return .range(8000, 8100)
        default: return .range(1024, 200)
        }
    }

    static func configuration(rules count: Int, seed: UInt64, topToBottom: Bool) -> RuleEngine.Configuration {
        var r = Seeded(state: seed)
        var rules: [Rule] = []
        for _ in 0..<count {
            var rule = Fx.rule([RuleAction.allow, .deny, .ask, .pass][r.pick(4)], app: appMatcher(&r), server: serverMatcher(&r),
                               port: portMatcher(&r), transport: [.any, .tcp, .udp][r.pick(3)] ,
                               direction: [.outgoing, .outgoing, .incoming, .both][r.pick(4)],
                               enabled: r.pick(9) != 0, created: Fx.t0.addingTimeInterval(Double(r.pick(50))), group: groups[[0, 0, 0, 1, 2][r.pick(5)]])
            if r.pick(15) == 0 { rule.lifetime = RuleLifetime.until(Fx.t0.addingTimeInterval(r.pick(2) == 0 ? -10 : 3600)) }
            if r.pick(12) == 0 { rule.scheduleID = schedule.id }
            if r.pick(30) == 0 { rule.scheduleID = schedule.id; rule.scheduledAction = RuleAction.deny }
            if r.pick(20) == 0 { rule.isPriority = true }
            if r.pick(10) == 0 { rule.coversHelpers = true }
            rules.append(rule)
        }
        let lists = [Fx.blocklist(["tracker.example.net", "*.ads.example.org", "10.9.0.0/16", "198.51.100.7"], name: "Trackers"),
                     Fx.blocklist(["*.slack.com"], name: "Browsers only", scope: .browsersOnly)]
        var configuration = RuleEngine.Configuration(rules: rules, groups: groups, blocklists: lists, appGroups: [appGroup, taggedGroup],
                                                     profile: nil, mode: .alert)
        configuration.hostGroups = [hostGroup, ownApp]
        configuration.schedules = [schedule]
        if topToBottom { configuration.order = (rules.map(\.id) + lists.map(\.id)).shuffledDeterministically(&r) }
        return configuration
    }

    static func requests(count: Int, seed: UInt64) -> [ConnectionRequest] {
        var r = Seeded(state: seed)
        let hosts: [String?] = ["wss-primary.slack.com", "www.example.net", "a.b.example.org", "example.org", "tracker.example.net", "x.ads.example.org",
                                "h7.example.com", "co.uk", "foo.slack.com", nil]
        let addresses = ["10.0.0.5", "10.1.2.3", "10.2.9.9", "10.9.4.4", "203.0.113.24", "198.51.100.7", "198.51.100.200", "2001:db8:1::a", "2001:db8:2::1f", "fe80::1"]
        return (0..<count).map { _ in
            let incoming = r.pick(5) == 0
            let host = r.pick(4) == 0 ? "H\(r.pick(500)).Example.com" : hosts[r.pick(hosts.count)]
            return ConnectionRequest(app: apps[r.pick(apps.count)], host: host, ip: r.pick(8) == 0 ? nil : addresses[r.pick(addresses.count)],
                                     port: [443, 80, 53, 8080, 8050, 1500, 22][r.pick(7)], transport: r.pick(3) == 0 ? .udp : .tcp,
                                     direction: incoming ? .incoming : .outgoing, onLocalSubnet: r.pick(6) == 0,
                                     localPort: incoming ? [443, 8050, 22, 9][r.pick(4)] : nil, onLinkSubnet: r.pick(10) == 0)
        }
    }
}

extension Array {
    fileprivate func shuffledDeterministically(_ generator: inout RuleIndexFixture.Seeded) -> [Element] {
        var copy = self
        for i in stride(from: copy.count - 1, to: 0, by: -1) { copy.swapAt(i, generator.pick(i + 1)) }
        return copy
    }
}

@Suite("Rule index, differential") struct RuleIndexDifferentialTests {
    private static let lookup: @Sendable (String) -> String? = { ip in ip.hasPrefix("203.") ? "PL" : nil }

    private func compare(topToBottom: Bool, seed: UInt64) {
        let configuration = RuleIndexFixture.configuration(rules: 3000, seed: seed, topToBottom: topToBottom)
        let indexed = RuleEngine(configuration, countryLookup: Self.lookup)
        let scanned = RuleEngine(configuration, reusing: nil, countryLookup: Self.lookup, usesIndex: false)
        var applicable = 0, decided = Set<UUID>()
        for request in RuleIndexFixture.requests(count: 400, seed: seed &+ 1) {
            let expected = scanned.applicableRules(for: request, now: Fx.t0).map(\.id)
            #expect(indexed.applicableRules(for: request, now: Fx.t0).map(\.id) == expected)
            let verdict = indexed.evaluate(request, now: Fx.t0)
            #expect(verdict == scanned.evaluate(request, now: Fx.t0))
            applicable += expected.count
            if let id = verdict.matchedRuleID { decided.insert(id) }
        }
        #expect(applicable > 2000)
        #expect(decided.count > 30)
    }

    @Test func mostSpecificWinsIsUnchangedByTheIndex() { compare(topToBottom: false, seed: 11) }
    @Test func topToBottomIsUnchangedByTheIndex() { compare(topToBottom: true, seed: 23) }
    @Test func anotherSeedAgrees() { compare(topToBottom: false, seed: 99) }

    @Test func serversBehindNAT64AreFoundByTheIndex() {
        for topToBottom in [false, true] {
            var configuration = RuleIndexFixture.configuration(rules: 300, seed: 5, topToBottom: topToBottom)
            let ranges = ["203.0.113.24", "203.0.113.0/24", "198.51.100.0/25", "0.0.0.0/0", "64:ff9b::/96", "64:ff9b::cb00:7118", "::/0"]
            let rules = ranges.enumerated().map { index, range in
                Rule(action: index % 2 == 0 ? .deny : .allow, condition: RuleCondition(server: .cidr(CIDR(range)!)), createdAt: Fx.t0, groupID: configuration.rules[0].groupID)
            }
            configuration.rules += rules
            if topToBottom { configuration.order = rules.map(\.id) + (configuration.order ?? []) }
            let indexed = RuleEngine(configuration, countryLookup: Self.lookup)
            let scanned = RuleEngine(configuration, reusing: nil, countryLookup: Self.lookup, usesIndex: false)
            for (ip, expected) in [("64:ff9b::cb00:7118", 6), ("64:ff9b::cb00:7119", 4), ("64:ff9b::c633:6407", 4), ("64:ff9b::c633:64c8", 3), ("64:ff9b::a01:203", 2)] {
                let request = Fx.req(Fx.node, host: nil, ip: ip)
                let found = indexed.applicableRules(for: request, now: Fx.t0).map(\.id)
                #expect(found == scanned.applicableRules(for: request, now: Fx.t0).map(\.id))
                #expect(rules.count { found.contains($0.id) } == expected, "\(ip)")
                #expect(indexed.evaluate(request, now: Fx.t0) == scanned.evaluate(request, now: Fx.t0))
            }
        }
    }
}
