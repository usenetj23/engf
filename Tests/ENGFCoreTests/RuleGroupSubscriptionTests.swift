import Foundation
import Testing
@testable import ENGFCore

@Suite("Subscribed rule groups")
struct RuleGroupSubscriptionTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let groupID = UUID()

    private func content(_ json: String) throws -> RuleGroupContent { try BlocklistDownload.readRuleGroup(Data(json.utf8)) }

    private func deny(_ domains: String...) throws -> RuleGroupContent {
        let rules = domains.map { #"{"action":"deny","process":"/usr/bin/curl","remote-domains":"\#($0)"}"# }
        return try content(#"{"name":"Feed","rules":[\#(rules.joined(separator: ","))]}"#)
    }

    private func subscription(_ items: [RuleGroupSubscription.Item] = []) throws -> RuleGroupSubscription {
        RuleGroupSubscription(groupID: groupID, url: try #require(URL(string: "https://rules.example/a.lsrules")), updatedAt: now, items: items)
    }

    @Test func onlyDenyRulesAreTaken() throws {
        let found = try content("""
        {"name":"Feed\\u0007","rules":[
          {"action":"deny","process":"/usr/bin/curl","remote-domains":"ads.example","priority":true},
          {"action":"allow","process":"any","remote":"any"},
          {"action":"allow","process":"any","remote":"any","priority":"override"},
          {"action":"ask","process":"/usr/bin/curl","remote":"any"},
          {"action":"deny","process":"/usr/bin/nc","remote":"any","disabled":true},
          {"action":"deny","process":"any","remote":"any"},
          {"action":"deny","process":"any","remote-domains":"com"},
          {"action":"deny","process":"any","remote-addresses":"0.0.0.0-127.255.255.255"},
          {"action":"deny","process":"any","remote":"bpf"},
          {"action":"deny","process":"any","remote":"list","remote-list":{"hostNames":["bad.example"]}},
          {"action":"deny","process":"/usr/bin/nc","remote":"list","remote-list":{"hostNames":["one.example"]}},
          {"action":"deny","process":"any","remote":"list","disabled":true,"remote-list":{"hostNames":["off.example"]}}
        ]}
        """)
        #expect(found.name == "Feed")
        #expect(found.conditions.map(\.server) == [.domain("ads.example")])
        #expect(found.entries.map(\.value) == ["bad.example"])
        #expect(found.notTaken.allow == 2 && found.notTaken.ask == 1 && found.notTaken.turnedOff == 2)
        #expect(found.notTaken.tooBroad == 3 && found.notTaken.notUnderstood == 2)
        let plan = RuleGroupPlan(found, for: try subscription(), rules: [], now: now)
        #expect(plan.added.allSatisfy { $0.action == .deny && !$0.isPriority && $0.groupID == groupID })
    }

    @Test(arguments: ["/usr/sbin/mDNSResponder", "/usr/libexec/configd", "/usr/libexec/trustd", "/usr/libexec/captiveagent", "/usr/libexec/syspolicyd", "/usr/libexec/nesessionmanager",
                      "identifier.APPLE/com.apple.softwareupdated", "identifier.APPLE/com.apple.mDNSResponder",
                      "/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated"])
    func programsTheMacNeedsKeepTheirNetwork(program: String) throws {
        for remote in [#""remote":"any""#, #""remote":"local-net""#, #""remote-domains":"com""#, #""remote-addresses":"0.0.0.0/1""#, #""remote":"any","ports":"53""#] {
            let found = try content(#"{"rules":[{"action":"deny","process":"\#(program)",\#(remote)},{"action":"deny","process":"/usr/bin/curl","remote":"any"}]}"#)
            #expect(found.conditions.count == 1 && found.notTaken.tooBroad == 1, "\(remote)")
        }
        #expect(try content(#"{"rules":[{"action":"deny","process":"\#(program)","remote-domains":"ads.example"}]}"#).conditions.count == 1)
    }

    @Test(arguments: ["/Applications/eNGF.app", "/Applications/eNGF.app/Contents/MacOS/eNGF", "identifier.TEAM/io.github.usenetj23.engf.app.filter",
                      "/Library/SystemExtensions/1/io.github.usenetj23.engf.app.filter.systemextension/Contents/MacOS/x"])
    func nothingIsTakenAgainstENGF(program: String) throws {
        let found = try content(#"{"rules":[{"action":"deny","process":"\#(program)","remote-domains":"github.com"},{"action":"deny","process":"/usr/bin/curl","remote":"any"}]}"#)
        #expect(found.conditions.count == 1 && found.notTaken.tooBroad == 1)
    }

    @Test(arguments: ["/Users/me/Applications/eNGF.app/Contents/MacOS/eNGF", "/Applications/eNGF.app.old/x", "/Applications/Other.app/Contents/eNGF.app/x",
                      "/opt/io.github.usenetj23.engf.app/x", "identifier.TEAM/io.github.usenetj23.engfother"])
    func aProgramWithASimilarNameIsNotENGF(program: String) throws {
        #expect(try content(#"{"rules":[{"action":"deny","process":"\#(program)","remote":"any"}]}"#).conditions.count == 1)
    }

    @Test func aTelemetryServiceOrAnAppMayLoseEverything() throws {
        let found = try content(#"{"rules":[{"action":"deny","process":"/usr/libexec/adprivacyd","remote":"any"},{"action":"deny","process":"/usr/libexec/rapportd","remote":"local-net"}]}"#)
        #expect(found.conditions.count == 2)
    }

    @Test(arguments: ["192.0.0.0/8", "172.0.0.0/8", "10.1.2.0/24", "192.168.1.1", "100.100.100.100", "169.254.0.0/16", "127.0.0.1", "224.0.0.251",
                      "255.255.255.255", "fe80::/10", "fe80::1", "fd00::/8", "fc00::/16", "::1", "ff02::fb"])
    func nothingOfTheLocalNetworkIsBlockedForEveryProgram(address: String) throws {
        for program in ["any", "/usr/sbin/mDNSResponder"] {
            let found = try content(#"{"rules":[{"action":"deny","process":"\#(program)","remote-addresses":"\#(address)"},{"action":"deny","process":"/usr/bin/curl","remote-addresses":"\#(address)"}],"denied-remote-addresses":["\#(address)","8.8.4.4"]}"#)
            #expect(found.conditions.count == 1 && found.entries.map(\.value) == ["8.8.4.4"] && found.notTaken.tooBroad == 2)
        }
        let named = try content(#"{"rules":[{"action":"deny","process":"any","remote-hosts":"\#(address)"}],"denied-remote-hosts":["bad.example"]}"#)
        #expect(named.conditions.isEmpty && named.entries.count == 1)
    }

    @Test func aPageOfTheRouterIsNotBlockedEither() throws {
        let entries = ["http://192.168.1.1/x", "http://bad.example/x", "http://１９２.１６８.１.１/x"].compactMap(BlocklistEntry.init)
        #expect(entries.count == 3 && RuleGroupReach(BlocklistEntries(entries)).entries == [.tooBroad, .fine, .tooBroad])
    }

    @Test func aPublicRangeIsStillTaken() throws {
        let found = try content(#"{"rules":[{"action":"deny","process":"any","remote-addresses":"193.0.0.0/8,2a00:1450::/32"},{"action":"deny","process":"any","remote":"local-net"}]}"#)
        #expect(found.conditions.count == 2 && found.notTaken.tooBroad == 1)
    }

    @Test func rangesThatTogetherCoverTheInternetAreLeftOut() throws {
        let first = (11..<61).map { "\"\($0).0.0.0/8\"" }.joined(separator: ","), second = (61..<100).map { "\"\($0).0.0.0/8\"" }.joined(separator: ",")
        let found = try content(#"{"rules":[{"action":"deny","process":"any","remote-addresses":[\#(first)]},{"action":"deny","process":"any","remote-domains":"ads.example"}],"denied-remote-addresses":[\#(second),"8.8.4.4"]}"#)
        #expect(found.conditions.map(\.server) == [.domain("ads.example")] && found.entries.map(\.value) == ["8.8.4.4"])
        #expect(found.notTaken.tooBroad == 89)
        let few = (11..<61).map { "\"\($0).0.0.0/8\"" }.joined(separator: ",")
        #expect(try content(#"{"denied-remote-addresses":[\#(few)]}"#).entries.count == 50)
        #expect(BlocklistEntries((0..<9).compactMap { BlocklistEntry("\(String(0x2000 + $0, radix: 16))::/16") }).areReachable == false)
    }

    @Test func theLibraryJudgesAsSwiftDid() {
        var random = SeededGenerator(7)
        let apps: [AppMatcher] = [.any, .any, .appleServices, .app(AppRef(name: "a", path: "/usr/sbin/mDNSResponder")), .app(AppRef(name: "a", path: "/usr/local/trustd")),
                                  .app(AppRef(name: "a", path: "/Library/SystemExtensions/1/io.github.usenetj23.engf.filter.systemextension")),
                                  .app(AppRef(name: "a", path: "/Applications/eNGF.app")), .app(AppRef(name: "a", path: "/tmp/kernel")),
                                  .app(AppRef(name: "a", bundleID: "com.apple.trustd")), .app(AppRef(name: "a", bundleID: "COM.apple.x.neagent")),
                                  .app(AppRef(name: "a", bundleID: "io.github.usenetj23.eNGF")), .app(AppRef(name: "a", bundleID: "com.example.trustd"))]
        func address() -> String {
            switch Int.random(in: 0..<6, using: &random) {
            case 0: "192.168.\(Int.random(in: 0..<256, using: &random)).1"
            case 1: "64:ff9b::\(String(Int.random(in: 0..<65_536, using: &random), radix: 16)):1"
            case 2: "\(String(Int.random(in: 0..<65_536, using: &random), radix: 16))::"
            default: (0..<4).map { _ in "\(Int.random(in: 0..<256, using: &random))" }.joined(separator: ".")
            }
        }
        var isWide = false
        func range() -> CIDR {
            let start = address()
            let lengths = switch (isWide, start.contains(":")) {
            case (true, true): 16...18
            case (true, false): 8...9
            case (false, let isLong): 0...(isLong ? 128 : 32)
            }
            return CIDR("\(start)/\(Int.random(in: lengths, using: &random))")!
        }
        var seen = [Int](repeating: 0, count: 3)
        for round in 0..<2_000 {
            isWide = round.isMultiple(of: 2)
            let conditions = (0..<Int.random(in: 0..<(isWide ? 200 : 12), using: &random)).map { _ -> RuleCondition in
                let server: ServerMatcher = switch Int.random(in: 0..<8, using: &random) {
                case 0: .any
                case 1: .domain(["com", "a.example", "10.0.0.1"].randomElement(using: &random)!)
                case 2: .host([address(), "a.example"].randomElement(using: &random)!)
                case 3: .network(.localNetwork)
                case 4: .regex("a+")
                default: .cidr(range())
                }
                return RuleCondition(app: apps.randomElement(using: &random)!, server: server)
            }
            let entries = BlocklistEntries((0..<Int.random(in: 0..<(isWide ? 200 : 20), using: &random)).compactMap { _ in
                BlocklistEntry([address(), range().description, "a.example", "http://\(address())/x"].randomElement(using: &random)!)
            })
            var ranges: [AppMatcher: [CIDR]] = [.any: OldRuleGroupReach.cidrRanges(of: entries.filter { !OldRuleGroupReach.isTooBroad($0) })]
            for condition in conditions where !OldRuleGroupReach.isTooBroad(condition) {
                if case .cidr(let range) = condition.server, let program = OldRuleGroupReach.limitedProgram(condition) { ranges[program, default: []].append(range) }
            }
            let excessive = Set(ranges.filter { OldRuleGroupReach.coverTooMuch($0.value) }.keys)
            let old = conditions.map { condition -> RuleGroupReach.Verdict in
                if OldRuleGroupReach.isTooBroad(condition) { return .tooBroad }
                guard case .cidr = condition.server, let program = OldRuleGroupReach.limitedProgram(condition) else { return .fine }
                return excessive.contains(program) ? .tooMuchTogether : .fine
            }
            let oldEntries = entries.map { entry -> RuleGroupReach.Verdict in
                OldRuleGroupReach.isTooBroad(entry) ? .tooBroad : entry.kind == .cidr && excessive.contains(.any) ? .tooMuchTogether : .fine
            }
            let new = RuleGroupReach(conditions, entries)
            #expect(new.conditions == old && new.entries == oldEntries, "round \(round)")
            for verdict in old + oldEntries { seen[Int(verdict.rawValue)] += 1 }
        }
        #expect(seen.allSatisfy { $0 > 100 }, "\(seen)")
    }

    @Test(arguments: [#""ports":"443""#, #""protocol":"udp""#, #""direction":"incoming""#])
    func aListForSomeConnectionsOnlyIsNotTakenWhole(limit: String) throws {
        let list = #""action":"deny","process":"any","remote":"list","remote-list":{"hostNames":["bad.example"]}"#
        let found = try content(#"{"rules":[{\#(list),\#(limit)},{\#(list.replacingOccurrences(of: "bad", with: "ok")),"ports":"any","protocol":"any","direction":"outgoing"}]}"#)
        #expect(found.entries.map(\.value) == ["ok.example"] && found.notTaken.notUnderstood == 1)
    }

    private func plainFile(_ count: Int) throws -> RuleGroupContent {
        try content(#"{"rules":[{"action":"deny","process":"any","remote-domains":[\#((0..<count).map { "\"n\($0).example\"" }.joined(separator: ","))]}]}"#)
    }

    @Test func aRuleWithASeparatorOfItsOwnStaysARule() throws {
        let first = RuleGroupPlan(try plainFile(20), for: try subscription(), rules: [], now: now)
        let own = first.added[3].id
        let plan = RuleGroupPlan(try plainFile(600), for: try subscription(first.items), rules: first.added, placed: [own], now: now)
        #expect(plan.moved.count == 19 && !plan.removed.contains(own) && plan.items.map(\.id) == [own])
        #expect(!plan.entries.map(\.value).contains("*.n3.example"))
    }

    @Test func inTopToBottomOrderRulesStayRulesUpToTheLimit() throws {
        let first = RuleGroupPlan(try plainFile(20), for: try subscription(), rules: [], now: now)
        let more = RuleGroupPlan(try plainFile(600), for: try subscription(first.items), rules: first.added, inOrder: true, now: now)
        #expect(more.added.count == 580 && more.removed.isEmpty && more.entries.isEmpty && more.leftOut == 0 && !more.listsPlainRules)
        let last = RuleGroupSubscription.Item(id: UUID(), condition: try #require(try plainFile(6_000).conditions.last))
        let full = RuleGroupPlan(try plainFile(6_000), for: try subscription([last]), rules: [], inOrder: true, now: now)
        #expect(full.added.count == RuleGroupContent.maxRules - 1 && full.leftOut == 1_000 && full.items.contains(last))
        var listing = try subscription(first.items)
        listing.listsPlainRules = true
        let listed = RuleGroupPlan(try plainFile(30), for: listing, rules: first.added, inOrder: true, now: now)
        #expect(listed.added.isEmpty && listed.removed.isEmpty && listed.entries.count == 10 && listed.listsPlainRules)
    }

    @Test func whateverTheUserSetsOnARuleMakesItTheirs() throws {
        let made = try #require(RuleGroupPlan(try deny("a.example"), for: try subscription(), rules: [], now: now).added.first)
        let mine = try subscription(), item = RuleGroupSubscription.Item(id: made.id, condition: made.condition)
        var counted = made
        (counted.matchCount, counted.lastMatchedAt, counted.sortOrder, counted.isEnabled, counted.modifiedAt) = (9, now, 4, false, now)
        #expect(mine.owns(made, as: item) && mine.owns(counted, as: item))
        let edits: [(inout Rule) -> Void] = [{ $0.name = "x" }, { $0.notes = "x" }, { $0.isPriority = true }, { $0.scheduleID = UUID() }, { $0.lifetime = .untilQuit },
                                             { $0.machineID = "x" }, { $0.extras = RuleExtras(alert: true) }, { $0.coversHelpers = true }, { $0.scheduledAction = .allow }]
        for edit in edits {
            var rule = made
            edit(&rule)
            #expect(!mine.owns(rule, as: item))
            let gone = RuleGroupPlan(try deny("b.example"), for: try subscription([item]), rules: [rule], now: now)
            #expect(gone.removed.isEmpty)
        }
    }

    @Test func theShortFormForManyServersBecomesTheList() throws {
        let json = """
        {"name":"Short","denied-remote-domains":["ads.example","com"],"denied-remote-hosts":["one.example","*.wide.example"],
         "denied-remote-addresses":["192.0.2.0-192.0.2.255","0.0.0.0/0"]}
        """
        let found = try content(json)
        #expect(Set(found.entries.map(\.value)) == ["*.ads.example", "one.example", "192.0.2.0/24"])
        #expect(found.notTaken.tooBroad == 1)
        #expect(RuleFileImport.looksLikeRuleFile(Data(json.utf8)))
    }

    @Test(arguments: ["", "not json", "[]", "{}", #"{"rules":[]}"#, "<!DOCTYPE html><html></html>",
                      #"{"rules":[{"action":"allow","process":"any","remote":"any"}]}"#, #"{"denied-remote-domains":[]}"#])
    func aFileWithNothingToBlockIsRefused(body: String) {
        #expect(throws: (any Error).self) { try BlocklistDownload.readRuleGroup(Data(body.utf8)) }
    }

    @Test func anUpdateAddsAndRemovesOnlyItsOwnRules() throws {
        let first = RuleGroupPlan(try deny("a.example", "b.example"), for: try subscription(), rules: [], now: now)
        let own = Rule(action: .allow, condition: RuleCondition(server: .host("mine.example")), groupID: groupID)
        let update = RuleGroupPlan(try deny("b.example", "c.example"), for: try subscription(first.items), rules: first.added + [own], now: now)
        #expect(update.added.map(\.condition.server) == [.domain("c.example")])
        #expect(update.removed == [first.added[0].id])
        #expect(Set(update.items.map(\.condition.server)) == [.domain("b.example"), .domain("c.example")])
    }

    @Test func aRuleTurnedOffStaysOffAlsoAfterTheFileDroppedItForAWhile() throws {
        let first = RuleGroupPlan(try deny("a.example", "b.example"), for: try subscription(), rules: [], now: now)
        var rules = first.added
        rules[0].isEnabled = false
        let same = RuleGroupPlan(try deny("a.example", "b.example"), for: try subscription(first.items), rules: rules, now: now)
        #expect(same.added.isEmpty && same.removed.isEmpty && same.items == first.items)

        let dropped = RuleGroupPlan(try deny("b.example"), for: try subscription(first.items), rules: rules, now: now)
        #expect(dropped.removed == [rules[0].id])
        let back = RuleGroupPlan(try deny("a.example", "b.example"), for: try subscription(dropped.items), rules: [rules[1]], now: now)
        #expect(back.added.map(\.isEnabled) == [false] && back.added.map(\.id) == [rules[0].id])
    }

    @Test func aRuleTheUserChangedMovedOrDeletedIsTheirs() throws {
        let first = RuleGroupPlan(try deny("a.example", "b.example", "c.example"), for: try subscription(), rules: [], now: now)
        var rules = Array(first.added.dropLast())
        rules[0].action = .allow
        rules[1].groupID = UUID()
        let again = RuleGroupPlan(try deny("a.example", "b.example", "c.example"), for: try subscription(first.items), rules: rules, now: now)
        #expect(again.added.isEmpty && again.removed.isEmpty)
        let gone = RuleGroupPlan(try deny("d.example"), for: try subscription(first.items), rules: rules, now: now)
        #expect(gone.removed.isEmpty)
    }

    @Test func manyPlainRulesBecomeListEntriesButNotOneTurnedOff() throws {
        let few = try content(#"{"rules":[{"action":"deny","process":"any","remote-domains":["n0.example","n1.example"]}]}"#)
        let first = RuleGroupPlan(few, for: try subscription(), rules: [], now: now)
        #expect(first.added.count == 2 && first.entries.isEmpty)
        var rules = first.added
        rules[0].isEnabled = false
        let names = (0...RuleGroupContent.maxPlainRules).map { "\"n\($0).example\"" }.joined(separator: ",")
        let many = try content(#"{"rules":[{"action":"deny","process":"any","remote-domains":[\#(names)]}]}"#)
        let plan = RuleGroupPlan(many, for: try subscription(first.items), rules: rules, now: now)
        #expect(plan.added.isEmpty && plan.removed == [rules[1].id])
        #expect(plan.moved == plan.removed && plan.listsPlainRules)
        let kept = RuleGroupPlan(many, for: try subscription(first.items), rules: rules, listBlocks: false, now: now)
        #expect(kept.added.isEmpty && kept.removed.isEmpty && !kept.entries.map(\.value).contains("*.n1.example"))
        var listing = try subscription(plan.items)
        listing.listsPlainRules = true
        let fewer = RuleGroupPlan(few, for: listing, rules: [rules[0]], now: now)
        #expect(fewer.added.isEmpty && fewer.entries.map(\.value) == ["*.n1.example"])
        #expect(plan.entries.count == RuleGroupContent.maxPlainRules && !plan.entries.map(\.value).contains("*.n0.example"))
    }

    @Test func aFileThatLostMostOfItsContentIsSuspicious() throws {
        let found = try deny("a.example", "b.example", "c.example", "d.example")
        #expect(!found.isShrunken(from: 8) && found.isShrunken(from: 10) && !found.isShrunken(from: 4))
    }

    @Test func checksFollowTheIntervalAndRetryAFailureSooner() {
        let ok = RuleGroupCheck(version: now, checkedAt: now)
        #expect(!ok.isDue(interval: nil, now: now + 6 * 86_400) && ok.isDue(interval: nil, now: now + 7 * 86_400))
        #expect(ok.isDue(interval: 3_600, now: now + 3_600) && ok.isDue(interval: nil, now: now - 60))
        let failed = RuleGroupCheck(version: now, checkedAt: now, problem: "offline")
        #expect(failed.isDue(interval: nil, now: now + 3_600))
        let waiting = RuleGroupCheck(version: now, checkedAt: now, problem: "review", isWaiting: true)
        #expect(!waiting.isDue(interval: nil, now: now + 3_600))
    }

    @Test func downloadsGoThroughTheListDownloader() async throws {
        let http = try #require(URL(string: "http://rules.example/a.lsrules"))
        await #expect(throws: BlocklistDownload.Failure.notHTTPS) { try await BlocklistDownload.fetchRuleGroup(http) }
        let url = try #require(URL(string: "https://rules.example/a.lsrules"))
        let (found, validators) = try await BlocklistDownload.fetchRuleGroup(url, validators: nil, protocolClasses: [RuleFeedStub.self])
        #expect(found.conditions.count == 1 && validators.etag == "\"v1\"")
        await #expect(throws: BlocklistDownload.Failure.notModified) {
            try await BlocklistDownload.fetchRuleGroup(url, validators: validators, protocolClasses: [RuleFeedStub.self])
        }
    }
}

private final class RuleFeedStub: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let known = request.value(forHTTPHeaderField: "If-None-Match") == "\"v1\""
        guard let url = request.url, let response = HTTPURLResponse(url: url, statusCode: known ? 304 : 200, httpVersion: nil,
                                                                    headerFields: ["ETag": "\"v1\""]) else { return }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if !known { client?.urlProtocol(self, didLoad: Data(#"{"rules":[{"action":"deny","process":"/usr/bin/curl","remote":"any"}]}"#.utf8)) }
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
