import Foundation
import Network
import Testing
@testable import ENGFCore

func completeOrder(_ order: [UUID], of rules: [Rule]) throws -> [UUID] {
    let setup = LiveSetup(), covers = LiveSetup.covers(of: rules, missingIn: order, hostGroups: [])
    let commands: [LiveSetup.Command] = [.put(rules, gone: [], order: nil), .putOrder(order), .reconcile(covers)]
    guard case .done(let changes, _, _) = try setup.run(commands, reading: .init(lists: [], held: []), mayLoosen: { false }) else { return [] }
    return changes.layout?.order?.ids ?? []
}

@Suite("RuleEngine precedence") struct RuleEnginePrecedenceTests {
    typealias F = Fx

    @Test func aNewRuleGoesAboveWhatWouldTakeEverythingItMatches() throws {
        let allowSSH = F.rule(.allow, port: .single(22))
        let blockAll = F.rule(.deny, created: F.t0)
        let web = F.rule(.allow, port: .single(443), created: F.t0.addingTimeInterval(1))
        let order = try completeOrder([allowSSH.id, blockAll.id], of: [allowSSH, blockAll, web])
        #expect(order == [allowSSH.id, web.id, blockAll.id])
    }

    @Test func aNamedRuleIsNamedInTheReason() {
        var auto = F.rule(.deny, server: .cidr(CIDR("203.0.113.5")!))
        auto.name = "Auto-block 203.0.113.5 (Connection burst)"
        let reason = RuleEngine(.init(rules: [auto], groups: [F.group])).evaluate(F.req(host: nil, ip: "203.0.113.5")).reason
        #expect(reason.hasPrefix("Auto-block 203.0.113.5 (Connection burst): Deny"))
        let plain = F.rule(.deny, server: .cidr(CIDR("203.0.113.5")!))
        #expect(RuleEngine(.init(rules: [plain], groups: [F.group])).evaluate(F.req(host: nil, ip: "203.0.113.5")).reason == plain.title())
    }

    @Test func whatCanNeverBeReachedIsReported() {
        let allowAll = F.rule(.allow)
        let denyHost = F.rule(.deny, server: .host("a.example"))
        let ids = [allowAll.id, denyHost.id]
        let found = RuleAnalyzer.unreachable(rules: [allowAll, denyHost], groups: [F.group], order: ids, now: F.t0)
        #expect(found == [denyHost.id: allowAll.id])
        #expect(RuleAnalyzer.unreachable(rules: [allowAll, denyHost], groups: [F.group], order: ids.reversed(), now: F.t0).isEmpty)
    }

    @Test func aContinuingRuleDecidesNothingAndItsExtrasRunAboveTheDecision() {
        var note = F.rule(.pass)
        note.extras = RuleExtras(alert: true)
        var deny = F.rule(.deny)
        deny.extras = RuleExtras(capture: true)
        let precedence = RuleEngine(.init(rules: [note, deny], groups: [F.group]))
        #expect(precedence.evaluate(F.req()).matchedRuleID == deny.id)
        #expect(Set(precedence.extraRules(for: F.req()).map(\.id)) == [note.id, deny.id])
        let below = RuleEngine(.init(rules: [note, deny], groups: [F.group], order: [deny.id, note.id]))
        #expect(below.extraRules(for: F.req()).map(\.id) == [deny.id])
        #expect(RuleEngine(.init(rules: [note], groups: [F.group])).evaluate(F.req()).matchedRuleID == nil)
        #expect(RuleAnalyzer.unreachable(rules: [note, deny], groups: [F.group], order: [note.id, deny.id], now: F.t0).isEmpty)
    }

    @Test func topToBottomTakesTheHighestMatchWhateverItsSpecificity() {
        let allowAll = F.rule(.allow)
        let denyHost = F.rule(.deny, server: .host("wss-primary.slack.com"))
        func engine(_ order: [Rule]) -> RuleEngine {
            RuleEngine(.init(rules: [allowAll, denyHost], groups: [F.group], order: order.map(\.id)))
        }
        #expect(engine([allowAll, denyHost]).evaluate(F.req()).matchedRuleID == allowAll.id)
        #expect(engine([denyHost, allowAll]).evaluate(F.req()).matchedRuleID == denyHost.id)
    }

    @Test func topToBottomPlacesBlocklistsAmongRules() {
        let list = F.blocklist(["wss-primary.slack.com"])
        let allow = F.rule(.allow)
        func verdict(_ order: [UUID]) -> Verdict {
            RuleEngine(.init(rules: [allow], groups: [F.group], blocklists: [list], order: order)).evaluate(F.req())
        }
        #expect(verdict([allow.id, list.id]).action == .allow)
        #expect(verdict([list.id, allow.id]).matchedBlocklistID == list.id)
    }

    @Test func thePrecedenceOrderDecidesAsPrecedenceDoes() {
        let rules = [F.rule(.allow), F.rule(.deny, server: .domain("slack.com")), F.rule(.allow, port: .single(443)),
                     F.rule(.allow, server: .host("wss-primary.slack.com")), F.rule(.deny)]
        let lists = [F.blocklist(["wss-primary.slack.com", "other.example"])]
        let order = RuleEngine.precedenceOrder(rules: rules, blocklists: lists)
        let precedence = RuleEngine(.init(rules: rules, groups: [F.group], blocklists: lists))
        let ordered = RuleEngine(.init(rules: rules, groups: [F.group], blocklists: lists, order: order))
        for request in [F.req(), F.req(host: "a.slack.com"), F.req(host: "other.example"), F.req(host: "x.example", port: 80),
                        F.req(host: "x.example")] {
            #expect(ordered.evaluate(request).source == precedence.evaluate(request).source)
        }
    }

    @Test func blocklistsStopIncomingConnectionsByAddressOnly() {
        let engine = F.engine([], blocklists: [F.blocklist(["203.0.113.0/24", "bad.example"])])
        let listed = F.req(host: nil, ip: "203.0.113.9", port: 51_234, direction: .incoming)
        #expect(engine.evaluate(listed).action == .deny)
        let named = F.req(host: "bad.example", ip: "198.51.100.9", port: 51_234, direction: .incoming)
        if case .blocklist = engine.evaluate(named).source { Issue.record("a caller's name must not match") }
    }

    @Test func anIncomingPortRuleIsAboutThisMacsPort() {
        let onSSH = F.rule(.deny, port: .single(22), direction: .incoming)
        var request = F.req(host: nil, ip: "203.0.113.9", port: 51_234, direction: .incoming)
        request.localPort = 22
        #expect(F.engine([onSSH]).evaluate(request).matchedRuleID == onSSH.id)
        request.port = 22
        request.localPort = 5_000
        #expect(F.engine([onSSH]).evaluate(request).matchedRuleID == nil)
        request.localPort = nil
        #expect(F.engine([onSSH]).evaluate(request).matchedRuleID == nil)
    }

    @Test func specificServerBeatsBroader() {
        let any = F.rule(.deny)
        let cidr = F.rule(.allow, server: .cidr(CIDR("203.0.113.0/24")!))
        let domain = F.rule(.deny, server: .domain("slack.com"))
        let host = F.rule(.allow, server: .host("wss-primary.slack.com"))
        #expect(F.engine([any, cidr]).evaluate(F.req()).action == .allow)
        #expect(F.engine([any, cidr, domain]).evaluate(F.req()).action == .deny)
        let v = F.engine([any, cidr, domain, host]).evaluate(F.req())
        #expect(v.action == .allow)
        #expect(v.matchedRuleID == host.id)
    }

    @Test func deeperDomainBeatsShallower() {
        let shallow = F.rule(.deny, server: .domain("slack.com"))
        let deep = F.rule(.allow, server: .domain("wss-primary.slack.com"))
        #expect(F.engine([shallow, deep]).evaluate(F.req()).action == .allow)
    }

    @Test func longerPrefixBeatsShorter() {
        let wide = F.rule(.deny, server: .cidr(CIDR("203.0.0.0/8")!))
        let narrow = F.rule(.allow, server: .cidr(CIDR("203.0.113.0/24")!))
        #expect(F.engine([wide, narrow]).evaluate(F.req()).action == .allow)
    }

    @Test func specificPortBeatsAnyPort() {
        let any = F.rule(.deny, server: .domain("slack.com"))
        let port = F.rule(.allow, server: .domain("slack.com"), port: .single(443))
        #expect(F.engine([any, port]).evaluate(F.req()).action == .allow)
        #expect(F.engine([any, port]).evaluate(F.req(port: 80)).action == .deny)
    }

    @Test func appSpecificBeatsGroupBeatsAnyApp() {
        let appGroup = AppGroup(name: "Chat", members: [F.slack.ref()])
        let anyApp = F.rule(.deny, server: .domain("slack.com"))
        let grp = F.rule(.allow, app: .group(appGroup.id), server: .domain("slack.com"))
        let app = F.rule(.deny, app: .app(F.slack.ref()), server: .domain("slack.com"))
        #expect(F.engine([anyApp, grp], appGroups: [appGroup]).evaluate(F.req()).action == .allow)
        #expect(F.engine([anyApp, grp, app], appGroups: [appGroup]).evaluate(F.req()).action == .deny)
    }

    @Test func crossDimensionOrderIsServerThenPortThenApp() {
        let allowSlackAnywhere = F.rule(.allow, app: .app(F.slack.ref()))
        let denyDomainForAll = F.rule(.deny, server: .domain("slack.com"))
        #expect(F.engine([allowSlackAnywhere, denyDomainForAll]).evaluate(F.req()).action == .deny)
        let appOnly = F.rule(.allow, app: .app(F.slack.ref()), server: .domain("slack.com"))
        let portOnly = F.rule(.deny, server: .domain("slack.com"), port: .single(443))
        #expect(F.engine([appOnly, portOnly]).evaluate(F.req()).action == .deny)
    }

    @Test func denyBeatsAllowAtEqualSpecificity() {
        let allow = F.rule(.allow, server: .domain("slack.com"), created: F.t0.addingTimeInterval(100))
        let deny = F.rule(.deny, server: .domain("slack.com"))
        #expect(F.engine([allow, deny]).evaluate(F.req()).action == .deny)
        #expect(F.engine([deny, allow]).evaluate(F.req()).action == .deny)
    }

    @Test func newestBreaksRemainingTies() {
        let older = F.rule(.allow, server: .domain("slack.com"), created: F.t0)
        let newer = F.rule(.allow, server: .domain("slack.com"), created: F.t0.addingTimeInterval(60))
        #expect(F.engine([older, newer]).evaluate(F.req()).matchedRuleID == newer.id)
        #expect(F.engine([newer, older]).evaluate(F.req()).matchedRuleID == newer.id)
    }

    @Test func aQuestionThatNeedsAnAllowBeatsAPlainOneWhicheverIsNewer() {
        for (priority, isNewer) in [(false, false), (false, true), (true, false), (true, true)] {
            var strict = F.rule(.ask, server: .domain("slack.com"), created: F.t0.addingTimeInterval(isNewer ? 60 : -60))
            var plain = F.rule(.ask, server: .domain("slack.com"))
            (strict.blocksUnlessAllowed, strict.isPriority, plain.isPriority) = (true, priority, priority)
            for rules in [[strict, plain], [plain, strict]] {
                #expect(F.engine(rules).evaluate(F.req()).matchedRuleID == strict.id)
                #expect(RuleEngine.precedenceOrder(rules: rules, blocklists: []) == [strict.id, plain.id])
            }
            let narrow = F.rule(.ask, server: .host("wss-primary.slack.com")), deny = F.rule(.deny, server: .domain("slack.com"))
            if !priority {
                #expect(F.engine([strict, narrow]).evaluate(F.req()).matchedRuleID == narrow.id)
                #expect(F.engine([strict, plain, deny]).evaluate(F.req()).matchedRuleID == deny.id)
            }
            strict.action = .allow
            #expect(F.engine([strict, plain]).evaluate(F.req()).matchedRuleID == plain.id)
        }
    }

    @Test(arguments: [false, true]) func theMarkOnlyMakesAVerdictStricter(topToBottom: Bool) {
        var stricter = 0
        for seed in 1...12 {
            var marked = RuleIndexFixture.configuration(rules: 260, seed: UInt64(seed), topToBottom: topToBottom)
            for index in marked.rules.indices {
                if index % 4 != 0 { marked.rules[index].action = .ask }
                if (index * 7 + seed) % 3 == 0 { marked.rules[index].blocksUnlessAllowed = true }
            }
            var plain = marked
            for index in plain.rules.indices { plain.rules[index].blocksUnlessAllowed = nil }
            let needing = Set(marked.rules.filter { $0.blocksUnlessAllowed == true }.map(\.id))
            let (engine, before) = (RuleEngine(marked), RuleEngine(plain))
            for request in RuleIndexFixture.requests(count: 400, seed: UInt64(seed) + 100) {
                let (was, now) = (before.evaluate(request, now: F.t0), engine.evaluate(request, now: F.t0))
                let (needed, needs) = (was.matchedRuleID.map(needing.contains) == true, engine.requiresAllow(now))
                #expect(was.action == now.action)
                guard now.action == .ask else { continue }
                #expect(needs || !needed)
                if needs == needed { #expect(was.matchedRuleID == now.matchedRuleID) } else { stricter += 1 }
            }
        }
        #expect(topToBottom ? stricter == 0 : stricter > 0)
    }

    @Test func aQuestionThatNeedsAnAllowIsNotRedundantToAPlainOne() {
        let broad = F.rule(.ask, server: .domain("slack.com"))
        var narrow = F.rule(.ask, server: .host("wss-primary.slack.com"))
        func redundant() -> [UUID] {
            RuleAnalysis([broad, narrow], in: .init(groups: [F.group], now: F.t0)).suggestions().filter { $0.kind == .redundant }.map(\.ruleID)
        }
        #expect(redundant() == [narrow.id])
        narrow.blocksUnlessAllowed = true
        #expect(redundant().isEmpty)
    }

    @Test func askRuleSitsBetweenDenyAndAllow() {
        let allow = F.rule(.allow, server: .domain("slack.com"))
        let ask = F.rule(.ask, server: .domain("slack.com"))
        let deny = F.rule(.deny, server: .domain("slack.com"))
        #expect(F.engine([allow, ask]).evaluate(F.req()).action == .ask)
        #expect(F.engine([allow, ask, deny]).evaluate(F.req()).action == .deny)
    }

    @Test func disabledRulesAndGroupsAreSkipped() {
        let off = F.rule(.deny, enabled: false)
        #expect(F.engine([off], mode: .silentAllow).evaluate(F.req()).action == .allow)
        var disabledGroup = F.group; disabledGroup.isEnabled = false
        let r = F.rule(.deny, group: disabledGroup)
        #expect(F.engine([r], groups: [disabledGroup], mode: .silentAllow).evaluate(F.req()).action == .allow)
    }

    @Test func groupsOutsideTheActiveProfileAreSkipped() {
        let privacy = RuleGroup(name: "Strict Privacy")
        let denyAll = F.rule(.deny, group: privacy)
        let homeProfile = Profile(name: "Home", enabledGroupIDs: [F.group.id])
        let strictProfile = Profile(name: "Strict", enabledGroupIDs: [F.group.id, privacy.id])
        let groups = [F.group, privacy]
        #expect(F.engine([denyAll], groups: groups, profile: homeProfile, mode: .silentAllow).evaluate(F.req()).action == .allow)
        #expect(F.engine([denyAll], groups: groups, profile: strictProfile, mode: .silentAllow).evaluate(F.req()).action == .deny)
        #expect(F.engine([denyAll], groups: groups, profile: nil, mode: .silentAllow).evaluate(F.req()).action == .deny)
    }

    @Test func expiredTemporaryRulesAreSkipped() {
        let past = F.rule(.deny, lifetime: .until(F.t0.addingTimeInterval(-1)))
        let future = F.rule(.deny, lifetime: .until(F.t0.addingTimeInterval(60)))
        let e1 = F.engine([past], mode: .silentAllow)
        #expect(e1.evaluate(F.req(), now: F.t0).action == .allow)
        let e2 = F.engine([future], mode: .silentAllow)
        #expect(e2.evaluate(F.req(), now: F.t0).action == .deny)
        #expect(e2.evaluate(F.req(), now: F.t0.addingTimeInterval(61)).action == .allow)
    }

    @Test func modeDefaultsApplyWhenNothingMatches() {
        let r = F.req()
        #expect(F.engine([], mode: .alert).evaluate(r).action == .ask)
        #expect(F.engine([], mode: .silentAllow).evaluate(r).action == .allow)
        #expect(F.engine([], mode: .silentDeny).evaluate(r).action == .deny)
        if case .modeDefault(let m) = F.engine([], mode: .silentDeny).evaluate(r).source { #expect(m == .silentDeny) } else { Issue.record("expected mode default") }
    }

    @Test func incomingDefaultComesFromTheProfile() {
        let incoming = F.req(direction: .incoming)
        var p = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        #expect(F.engine([], profile: p, mode: .silentAllow).evaluate(incoming).action == .deny)
        p.incomingDefault = .allow
        #expect(F.engine([], profile: p, mode: .silentDeny).evaluate(incoming).action == .allow)
    }

    @Test func systemDHCPRepliesAreAllowedOverIncomingDenyAndRules() {
        let configd = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .apple)
        let p = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        let denyAll = F.rule(.deny, direction: .both)
        let e = F.engine([denyAll], profile: p, mode: .silentDeny)
        let offer = F.req(configd, host: nil, ip: "172.20.10.1", port: 67, transport: .udp, direction: .incoming)
        #expect(e.evaluate(offer).action == .allow)
        #expect(e.evaluate(offer).source == .systemEssential)
        #expect(e.evaluate(F.req(configd, host: nil, ip: "ff02::1:2", port: 547, transport: .udp)).action == .allow)
    }

    @Test func dhcpExemptionNeedsTheSignedSystemDaemon() {
        let p = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        let e = RuleEngine(groups: [F.group], profile: p, mode: .silentDeny, allowIncomingFromLocalNetwork: false)
        let impostor = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .adHoc)
        #expect(e.evaluate(F.req(impostor, host: nil, ip: "172.20.10.1", port: 67, transport: .udp, direction: .incoming)).action == .deny)
        #expect(e.evaluate(F.req(F.node, host: nil, ip: "172.20.10.1", port: 67, transport: .udp, direction: .incoming)).action == .deny)
        let configd = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .apple)
        #expect(e.evaluate(F.req(configd, host: nil, ip: "172.20.10.1", port: 53, transport: .udp)).action == .deny)
        #expect(e.evaluate(F.req(configd, host: nil, ip: "172.20.10.1", port: 67, transport: .tcp)).action == .deny)
    }

    @Test func directionConditionIsRespected() {
        let denyIncoming = Profile(name: "Home", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        let outOnly = F.rule(.allow, direction: .outgoing)
        #expect(F.engine([outOnly], profile: denyIncoming, mode: .silentDeny).evaluate(F.req(direction: .incoming)).action == .deny)
        let both = F.rule(.allow, direction: .both)
        #expect(F.engine([both], profile: denyIncoming, mode: .silentDeny).evaluate(F.req(direction: .incoming)).action == .allow)
    }

    @Test func incomingIsAllowedUnlessTheUserChoosesDeny() {
        let incoming = F.req(direction: .incoming)
        #expect(F.engine([], mode: .silentDeny).evaluate(incoming).action == .allow)
        #expect(Profile(name: "New").incomingDefault == .allow)
        #expect(F.engine([], profile: Profile(name: "New", enabledGroupIDs: [F.group.id]), mode: .silentDeny).evaluate(incoming).action == .allow)
    }

    @Test func quicMatchesUDPRules() {
        let udp = F.rule(.allow, transport: .udp)
        #expect(F.engine([udp], mode: .silentDeny).evaluate(F.req(transport: .quic)).action == .allow)
        #expect(F.engine([udp], mode: .silentDeny).evaluate(F.req(transport: .tcp)).action == .deny)
    }

    @Test func reasonStringNamesTheRule() {
        let r = F.rule(.allow, app: .app(F.slack.ref()), server: .domain("slack.com"))
        #expect(F.engine([r]).evaluate(F.req()).reason == "Allow Slack → any server in slack.com")
        let d = F.rule(.deny, server: .domain("tracker-network.example"))
        #expect(F.engine([d]).evaluate(F.req(host: "ads.tracker-network.example")).reason == "Deny all → any server in tracker-network.example")
    }

    @Test func filterOffAllowsEverything() {
        let e = RuleEngine(rules: [F.rule(.deny)], groups: [F.group], mode: .silentDeny, filterEnabled: false)
        let v = e.evaluate(F.req())
        #expect(v.action == .allow)
        #expect(v.source == .filterDisabled)
    }

    @Test func appIdentificationBySignatureAndPath() {
        let bySig = F.rule(.allow, app: .app(F.slack.ref(by: .signature)))
        #expect(F.engine([bySig], mode: .silentDeny).evaluate(F.req()).action == .allow)
        #expect(F.engine([bySig], mode: .silentDeny).evaluate(F.req(F.safari)).action == .deny)
        let nodeRule = F.rule(.allow, app: .app(F.node.ref()))
        #expect(F.engine([nodeRule], mode: .silentDeny).evaluate(F.req(F.node)).action == .allow)
        var moved = F.node; moved.path = "/usr/local/bin/node"; moved.id = moved.path
        #expect(F.engine([nodeRule], mode: .silentDeny).evaluate(F.req(moved)).action == .deny)
    }
}

@Suite("Blocklists and DNS aliases") struct BlocklistAliasTests {
    typealias F = Fx
    private let asked = "metrics.shop.example", alias = "x.tracker.example"

    private func request(_ aliases: [String]? = nil, app: AppIdentity = F.safari, direction: TrafficDirection = .outgoing) -> ConnectionRequest {
        var request = F.req(app, host: asked, ip: "198.51.100.7")
        request.direction = direction
        request.aliases = [asked: aliases ?? ["cdn.example", alias]]
        return request
    }

    private func verdict(_ rules: [Rule] = [], lists: [Blocklist]? = nil, order: [UUID]? = nil, for request: ConnectionRequest? = nil,
                         _ change: (inout RuleEngine.Configuration) -> Void = { _ in }) -> Verdict {
        var c = RuleEngine.Configuration(rules: rules, groups: [F.group], blocklists: lists ?? [F.blocklist(["*.tracker.example"], name: "Trackers")],
                                         mode: .silentAllow, order: order)
        c.blocklistsFollowAliases = true
        change(&c)
        let engine = RuleEngine(c), request = request ?? self.request()
        let verdict = engine.evaluate(request, now: F.t0)
        #expect(!engine.isRefused)
        return verdict
    }

    @Test func aListedAliasIsBlockedAndNamed() {
        let list = F.blocklist(["*.tracker.example"], name: "Trackers")
        let v = verdict(lists: [list])
        #expect(v.action == .deny && v.source == .blocklist(id: list.id, entry: "*.tracker.example"))
        #expect(v.reason == "Blocked by blocklist “Trackers” (matches *.tracker.example) because metrics.shop.example is an alias of x.tracker.example")
        #expect(verdict(lists: [F.blocklist([alias])]).action == .deny)
    }

    @Test func offByDefaultAndOnlyForItsOwnName() {
        #expect(!RuleEngine.Configuration().blocklistsFollowAliases && !AppSettings().blocklistsFollowAliases)
        #expect(verdict { $0.blocklistsFollowAliases = false }.action == .allow)
        #expect(verdict(for: request([])).action == .allow)
        var other = request()
        other.host = "www.shop.example"
        #expect(verdict(for: other).action == .allow, "aliases belong to the name they were given for")
        other.host = nil
        #expect(verdict(for: other).action == .allow)
        #expect(verdict(for: request(direction: .incoming)).action == .allow, "a caller's name is not evidence")
    }

    @Test func noRuleEverMatchesAnAlias() {
        let allow = F.rule(.allow, server: .host(alias)), deny = F.rule(.deny, server: .domain("tracker.example"))
        #expect(verdict([allow], lists: []) { $0.mode = .silentDeny }.action == .deny)
        #expect(verdict([deny], lists: []).action == .allow)
        #expect(verdict([F.rule(.ask, server: .host(alias))], lists: []).action == .allow)
    }

    @Test func anAllowForTheNameBeatsEveryAliasEntry() throws {
        func group(_ entry: String, kind: HostGroup.Kind = .group, ports: [String] = []) -> HostGroup {
            var group = HostGroup(name: entry, entries: [entry], kind: kind)
            group.ports = ports
            return group
        }
        let named = [group(asked), group("*.shop.example"), group("*.shop.example", kind: .application, ports: ["443"])], ranges = group("198.51.100.0/24")
        let ports = PortGroup(name: "Web", entries: ["80", "443"])
        let wins: [ServerMatcher] = [.host(asked), .domain(asked), .domain("shop.example"), .domain("example")] + named.map { .group($0.id) }
        let loses: [ServerMatcher] = [.any, .regex("metrics"), .cidr(try #require(CIDR("198.51.100.0/24"))), .group(ranges.id)]
        let deep = "a.b.c.d.tracker.example"
        for entry in [deep, "*.b.c.d.tracker.example", "*.tracker.example"] {
            for (servers, isAllowed) in [(wins, true), (loses, false)] {
                for server in servers {
                    for app in [AppMatcher.any, .app(F.safari.ref())] {
                        for port in [PortMatcher.any, .single(443), .range(400, 500), .group(ports.id)] {
                            let allow = F.rule(.allow, app: app, server: server, port: port)
                            let v = verdict([allow], lists: [F.blocklist([entry])], for: request([deep])) {
                                ($0.hostGroups, $0.portGroups) = (named + [ranges], [ports])
                            }
                            #expect(isAllowed ? v.matchedRuleID == allow.id : v.matchedBlocklistID != nil, "\(server) \(app) \(port) \(entry)")
                        }
                    }
                }
            }
        }
        var broad = F.rule(.allow, app: .app(F.safari.ref()))
        broad.isPriority = true
        #expect(verdict([broad]).matchedRuleID == broad.id)
        let ownDeny = F.rule(.deny, server: .host(asked))
        #expect(verdict([ownDeny]).matchedRuleID == ownDeny.id)
    }

    @Test func anEntryForTheOwnNameKeepsItsRank() {
        let own = F.blocklist(["*.shop.example"], name: "Own"), exact = F.blocklist([alias], name: "Exact")
        let v = verdict([F.rule(.allow, server: .domain("example"))], lists: [exact, own])
        #expect(v.matchedBlocklistID == own.id)
        let address = F.blocklist(["198.51.100.0/24"], name: "Address")
        #expect(verdict(lists: [address, exact]).matchedBlocklistID == exact.id)
    }

    @Test func aLookupIsNotJudgedByAliases() {
        let resolver = AppIdentity(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder", signing: .apple)
        func lookup(_ app: AppIdentity, _ transport: TransportProtocol, port: UInt16 = 53) -> ConnectionRequest {
            var request = F.req(app, host: asked, ip: "10.255.255.1", port: port, transport: transport)
            request.aliases = [asked: [alias]]
            return request
        }
        for request in [lookup(resolver, .udp), lookup(resolver, .tcp), lookup(F.node, .udp), lookup(resolver, .tcp, port: 853)] {
            #expect(verdict(for: request).action == .allow)
            #expect(verdict(lists: [F.blocklist([asked])], for: request).action == .deny, "its own name still decides")
        }
        #expect(verdict(for: lookup(F.node, .tcp, port: 443)).action == .deny)
        #expect(verdict().action == .deny, "the connection itself")
    }

    @Test func anExceptionForTheAliasSetsItAsideWithoutAllowing() {
        let exception = F.rule(.allow, server: .host(alias))
        #expect(verdict([exception]).source == .modeDefault(.silentAllow))
        #expect(verdict([exception]) { $0.mode = .silentDeny }.source == .modeDefault(.silentDeny), "it opens nothing")
        let forNode = F.rule(.allow, app: .app(F.node.ref()), server: .host(alias))
        #expect(verdict([forNode]).action == .deny, "an exception of another program")
        let ownDeny = F.rule(.deny, server: .domain("shop.example"))
        #expect(verdict([exception, ownDeny]).matchedRuleID == ownDeny.id)
        let further = verdict([exception], for: request([alias, "y.tracker.example"]))
        #expect(further.action == .deny && further.reason.hasSuffix("alias of y.tracker.example"))
    }

    @Test func topToBottomTheListDecidesAtItsPlace() {
        let list = F.blocklist(["*.tracker.example"]), allow = F.rule(.allow, app: .app(F.safari.ref()))
        #expect(verdict([allow], lists: [list], order: [list.id, allow.id]).matchedBlocklistID == list.id)
        #expect(verdict([allow], lists: [list], order: [allow.id, list.id]).matchedRuleID == allow.id)
        let exception = F.rule(.allow, server: .host(alias))
        #expect(verdict([exception], lists: [list], order: [list.id, exception.id]).action == .deny)
        #expect(verdict([exception], lists: [list], order: [exception.id, list.id]).action == .allow)
    }

    @Test func theOwnNameThenTheEarlierAliasComesFirst() {
        let own = F.blocklist(["*.shop.example"], name: "Own"), other = F.blocklist(["*.tracker.example"], name: "Trackers")
        #expect(verdict(lists: [other, own]).matchedBlocklistID == own.id)
        let exact = F.blocklist([alias], name: "Exact")
        #expect(verdict(lists: [own, exact]).matchedBlocklistID == own.id)
        #expect(verdict(lists: [other, exact], for: request(["y.tracker.example", alias])).matchedBlocklistID == other.id)
    }

    @Test func listsKeepTheirScopeStateAndAddresses() {
        var browsers = F.blocklist(["*.tracker.example"])
        browsers.scope = .browsersOnly
        #expect(verdict(lists: [browsers]).action == .deny)
        #expect(verdict(lists: [browsers], for: request(app: F.node)).action == .allow)
        var trial = F.blocklist(["*.tracker.example"], name: "Trial")
        trial.status = .reportOnly
        let v = verdict(lists: [trial])
        #expect(v.action == .allow && v.wouldHave == .deny)
        #expect(ConnectionExplainer.request(from: entry(v), app: F.safari).aliases == [asked: [alias]])
    }

    @Test func pauseLockdownAndMonitoringApplyAsToAnyBlock() {
        #expect(verdict { $0.pause = FilterPause(until: F.t0.addingTimeInterval(60)) }.source == .paused)
        #expect(verdict { $0.filterEnabled = false }.source == .filterDisabled)
        #expect(verdict { $0.lockdown = true }.action == .deny)
        let exception = F.rule(.allow, server: .host(alias))
        #expect(verdict([exception]) { $0.lockdown = true }.source == .lockdown, "an exception opens nothing in Lockdown")
        let v = verdict { $0.monitorOnly = true }
        #expect(v.action == .allow && v.wouldHave == .deny && v.matchedBlocklistID != nil)
        #expect(VerdictReason.aliases(in: v.reason) == [asked: [alias]])
    }

    private func entry(_ v: Verdict) -> LogEntry {
        let c = Connection(app: F.safari, endpoint: Endpoint(host: asked, ip: "198.51.100.7", port: 443, transport: .tcp), verdict: v)
        return LogEntry(c)
    }

    @Test func whatReadsTheReasonGetsTheAliasBack() {
        let list = F.blocklist(["*.tracker.example"], name: "Trackers"), v = verdict(lists: [list])
        var c = Connection(app: F.safari, endpoint: Endpoint(host: asked, ip: "198.51.100.7", port: 443, transport: .tcp), verdict: v)
        #expect(ConnectionRequest(c).aliases == [asked: [alias]])
        c.verdict.source = .rule(UUID())
        #expect(ConnectionRequest(c).aliases.isEmpty, "the name of a rule may say anything")
        var configuration = RuleEngine.Configuration(groups: [F.group], blocklists: [list], mode: .silentAllow)
        configuration.blocklistsFollowAliases = true
        let explained = ConnectionExplainer.explain(entry: entry(v), app: F.safari, engine: RuleEngine(configuration), now: F.t0)
        #expect(explained.source == .blocklist && explained.listName == "Trackers" && explained.listEntry == "*.tracker.example")
        #expect(explained.today?.decision == .deny && explained.changedSince == nil)
        configuration.blocklistsFollowAliases = false
        #expect(ConnectionExplainer.explain(entry: entry(v), app: F.safari, engine: RuleEngine(configuration), now: F.t0).today?.decision == .allow)
    }

    @Test func onlyTheEndOfAReasonNamesAnAlias() {
        let plain = "Blocked by blocklist “x) because a.example is an alias of b.example” (matches http://c.example/(1))"
        #expect(VerdictReason.aliases(in: plain).isEmpty)
        #expect(VerdictReason.aliases(in: plain + " because d.example is an alias of e.example") == ["d.example": ["e.example"]])
        #expect(VerdictReason.aliases(in: "Blocked by blocklist “x” (matches y)").isEmpty)
        #expect(VerdictReason.aliases(in: ") because  is an alias of ").isEmpty)
    }

    @Test func aNameReadFromTLSBringsItsAliases() {
        var c = RuleEngine.Configuration(groups: [F.group], blocklists: [F.blocklist(["*.tracker.example"])], mode: .silentAllow)
        c.blocklistsFollowAliases = true
        let unnamed = F.req(F.safari, host: nil, ip: "198.51.100.7"), engine = RuleEngine(c)
        #expect(ServerNameSniffer.denial(of: unnamed, named: asked, aliases: [alias], engine: engine)?.action == .deny)
        #expect(ServerNameSniffer.denial(of: unnamed, named: asked, engine: engine) == nil)
    }

    @Test func aConfigurationWithoutTheFieldReadsAsOff() throws {
        var c = RuleEngine.Configuration()
        c.blocklistsFollowAliases = true
        let data = try JSONEncoder().encode(c)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: data).blocklistsFollowAliases)
        var fields = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        fields["blocklistsFollowAliases"] = nil
        #expect(try !JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONSerialization.data(withJSONObject: fields)).blocklistsFollowAliases)
        #expect(c.fingerprint != RuleEngine.Configuration().fingerprint)
    }
}

@Suite("Blocklists in the engine") struct BlocklistEngineTests {
    typealias F = Fx

    @Test func blocklistDeniesAndNamesTheEntry() {
        let bl = F.blocklist(["*.tracker-network.example"], name: "Trackers & ads")
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        let v = e.evaluate(F.req(F.safari, host: "ads.tracker-network.example", ip: "198.51.100.201"))
        #expect(v.action == .deny)
        #expect(v.matchedBlocklistID == bl.id)
        #expect(v.reason.contains("Trackers & ads") && v.reason.contains("*.tracker-network.example"))
        #expect(e.evaluate(F.req(F.safari, host: "www.apple.com", ip: "192.0.2.80")).action == .allow)
    }

    @Test func addressEntryDoesNotBlockANamedConnectionToASharedCDNAddress() {
        let bl = F.blocklist(["185.199.108.153", "185.199.108.0/24", "*.bad.example"], name: "Reputation")
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(F.safari, host: "updates.zen-browser.app", ip: "185.199.108.153")).action == .allow)
        #expect(e.evaluate(F.req(F.safari, host: "c2.bad.example", ip: "185.199.108.153")).action == .deny)
        #expect(e.evaluate(F.req(F.safari, host: nil, ip: "185.199.108.153")).action == .deny)
        let own = F.blocklist(["203.0.113.9"])
        #expect(F.engine([], blocklists: [own], mode: .silentAllow).evaluate(F.req(F.safari, host: "x.example", ip: "203.0.113.9")).action == .deny)
    }

    @Test func browsersOnlyListBlocksBrowsersAndIgnoresOtherApps() {
        let bl = F.blocklist(["*.ads.example"], scope: .browsersOnly)
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(F.safari, host: "ads.ads.example")).action == .deny)
        #expect(e.evaluate(F.req(F.slack, host: "ads.ads.example")).action == .allow)
        #expect(e.evaluate(F.req(F.node, host: "ads.ads.example")).action == .allow)
    }

    @Test func aBrowsersOnlyEntryDoesNotHideAnAllAppsEntryForAnotherApp() {
        let browsers = F.blocklist(["host.ads.example"], name: "Browsers", scope: .browsersOnly)
        let everyone = F.blocklist(["*.ads.example"], name: "Everyone", scope: .allApps)
        for order in [[browsers, everyone], [everyone, browsers]] {
            let e = F.engine([], blocklists: order, mode: .silentAllow)
            #expect(e.evaluate(F.req(F.slack, host: "host.ads.example")).matchedBlocklistID == everyone.id)
            #expect(e.evaluate(F.req(F.safari, host: "host.ads.example")).matchedBlocklistID == browsers.id)
        }
    }

    @Test func allAppsListStillBlocksEveryApp() {
        let bl = F.blocklist(["*.ads.example"], scope: .allApps)
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(F.safari, host: "ads.ads.example")).action == .deny)
        #expect(e.evaluate(F.req(F.slack, host: "ads.ads.example")).action == .deny)
        #expect(e.evaluate(F.req(F.node, host: "ads.ads.example")).action == .deny)
    }

    static let geoLookup: @Sendable (String) -> String? = { ip in
        ip.hasPrefix("198.18.") ? "CN" : (ip.hasPrefix("203.0.113.") ? "US" : nil)
    }

    @Test func geoCountriesRuleMatchesOnlyListedCountries() {
        var rule = F.rule(.deny)
        rule.condition.geo = .countries(["CN"])
        let e = F.engine([rule], mode: .silentAllow, countryLookup: Self.geoLookup)
        #expect(e.evaluate(F.req(host: nil, ip: "198.18.0.5")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.24")).action == .allow)
        #expect(e.evaluate(F.req(host: nil, ip: "10.1.1.1")).action == .allow)
    }

    @Test func geoExceptRuleMatchesEveryCountryExceptListed() {
        var rule = F.rule(.deny)
        rule.condition.geo = .except(["CN"])
        let e = F.engine([rule], mode: .silentAllow, countryLookup: Self.geoLookup)
        #expect(e.evaluate(F.req(host: nil, ip: "198.18.0.5")).action == .allow)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.24")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "10.1.1.1")).action == .allow)
    }

    @Test func geoRuleStaysInertWithoutCountryLookup() {
        var rule = F.rule(.deny)
        rule.condition.geo = .countries(["CN"])
        let e = F.engine([rule], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: nil, ip: "198.18.0.5")).action == .allow)
    }

    @Test func wildcardCoversBareDomainButNotLookalikes() {
        let e = F.engine([], blocklists: [F.blocklist(["*.tracker.example"])], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: "tracker.example")).action == .deny)
        #expect(e.evaluate(F.req(host: "a.b.tracker.example")).action == .deny)
        #expect(e.evaluate(F.req(host: "nottracker.example")).action == .allow)
    }

    @Test func userAllowOfEqualSpecificityBeatsBlocklist() {
        let bl = F.blocklist(["*.adserver.example"])
        let exception = F.rule(.allow, server: .domain("adserver.example"))
        let e = F.engine([exception], blocklists: [bl], mode: .silentAllow)
        let v = e.evaluate(F.req(host: "cdn.adserver.example"))
        #expect(v.action == .allow)
        #expect(v.matchedRuleID == exception.id)
    }

    @Test func narrowerUserAllowBeatsBlocklist() {
        let bl = F.blocklist(["*.adserver.example"])
        let exception = F.rule(.allow, server: .host("cdn.adserver.example"))
        let e = F.engine([exception], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: "cdn.adserver.example")).action == .allow)
        #expect(e.evaluate(F.req(host: "x.adserver.example")).action == .deny)
    }

    @Test func broaderUserAllowLosesToBlocklist() {
        let bl = F.blocklist(["*.tracker.example"])
        let broad = F.rule(.allow, app: .app(F.safari.ref()))
        let e = F.engine([broad], blocklists: [bl], mode: .silentAllow)
        let v = e.evaluate(F.req(F.safari, host: "ads.tracker.example"))
        #expect(v.action == .deny)
        #expect(v.matchedBlocklistID == bl.id)
    }

    @Test func blocklistIPAndCIDREntries() {
        let bl = F.blocklist(["198.51.100.0/24", "203.0.113.66"])
        let e = F.engine([], blocklists: [bl], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: nil, ip: "198.51.100.7")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.66")).action == .deny)
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.67")).action == .allow)
    }

    @Test func disabledBlocklistAndProfileScopingAreHonoured() {
        let off = F.blocklist(["*.x.example"], enabled: false)
        #expect(F.engine([], blocklists: [off], mode: .silentAllow).evaluate(F.req(host: "a.x.example")).action == .allow)
        let on = F.blocklist(["*.x.example"])
        let withList = Profile(name: "Office", enabledGroupIDs: [F.group.id], enabledBlocklistIDs: [on.id])
        let without = Profile(name: "Home", enabledGroupIDs: [F.group.id], enabledBlocklistIDs: [])
        #expect(F.engine([], blocklists: [on], profile: withList, mode: .silentAllow).evaluate(F.req(host: "a.x.example")).action == .deny)
        #expect(F.engine([], blocklists: [on], profile: without, mode: .silentAllow).evaluate(F.req(host: "a.x.example")).action == .allow)
    }

    @Test func blocklistsOnlyApplyToOutgoing() {
        let e = F.engine([], blocklists: [F.blocklist(["*.x.example"])], mode: .silentAllow)
        #expect(e.evaluate(F.req(host: "a.x.example", direction: .incoming)).source == .incomingDefault)
    }
}

@Suite("Owner of the process and verified developers") struct OwnerAndSignatureRuleTests {
    typealias F = Fx

    private func matches(_ change: (inout RuleCondition) -> Void, _ request: ConnectionRequest) -> Bool {
        var rule = F.rule(.deny)
        change(&rule.condition)
        return RuleEngine(.init(rules: [rule], groups: [F.group])).evaluate(request).matchedRuleID == rule.id
    }

    private func request(uid: UInt32? = nil, signing: CodeSigning? = nil) -> ConnectionRequest {
        var request = F.req()
        request.app.userID = uid
        if let signing { request.app.signing = signing }
        return request
    }

    @Test func systemAndOnePerson() {
        #expect(matches({ $0.owner = .system }, request(uid: 0)) && matches({ $0.owner = .system }, request(uid: 88)))
        #expect(!matches({ $0.owner = .system }, request(uid: 501)))
        #expect(matches({ $0.owner = .user(501) }, request(uid: 501)) && !matches({ $0.owner = .user(501) }, request(uid: 502)))
    }

    @Test func anUnknownOwnerMatchesNoOwnerRule() { #expect(!matches({ $0.owner = .system }, request())) }

    @Test(arguments: [CodeSigning.Kind.adHoc, .unsigned])
    func verifiedOnlyLeavesOutTheRest(kind: CodeSigning.Kind) {
        #expect(!matches({ $0.verifiedOnly = true }, request(signing: CodeSigning(kind: kind))))
        #expect(matches({ $0.verifiedOnly = true }, request(signing: .apple)))
    }

    @Test func verifiedOnlyLeavesOutDevelopmentBuilds() {
        var signing = CodeSigning.developer("Someone", team: "T1")
        #expect(matches({ $0.verifiedOnly = true }, request(signing: signing)))
        signing.isDevelopment = true
        #expect(!matches({ $0.verifiedOnly = true }, request(signing: signing)))
    }

    @Test func eachMakesARuleMoreSpecific() {
        let plain = RuleCondition()
        var owner = plain, verified = plain
        owner.owner = .system
        verified.verifiedOnly = true
        #expect(owner.specificity > plain.specificity && verified.specificity > plain.specificity)
    }

    @Test func aBroadRuleCoversTheNarrowedOneButNotTheOtherWay() {
        let broad = F.rule(.deny)
        var narrow = F.rule(.deny)
        narrow.condition.owner = .system
        narrow.condition.verifiedOnly = true
        #expect(RuleAnalyzer.includes(broad, narrow) && !RuleAnalyzer.includes(narrow, broad))
    }

    @Test func survivesSaving() throws {
        var condition = RuleCondition()
        condition.owner = .user(501)
        condition.verifiedOnly = true
        let back = try JSONDecoder().decode(RuleCondition.self, from: JSONEncoder().encode(condition))
        #expect(back == condition)
    }
}

@Suite("Unanswered alerts") struct UnansweredAlertTests {
    @Test func defaultsKeepTheOldBehaviour() {
        let configuration = RuleEngine.Configuration()
        #expect(configuration.alertTimeout == 120 && !configuration.allowUnanswered)
    }

    @Test(arguments: [(0, 10), (30, 30), (100_000, 600), (-5, 10)])
    func theTimeIsKeptWithinBounds(given: Int, held: Int) {
        #expect(RuleEngine.Configuration(alertTimeout: given).heldSeconds == held)
    }

    @Test func survivesSendingToTheFilter() throws {
        let sent = RuleEngine.Configuration(alertTimeout: 45, allowUnanswered: true)
        let back = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(sent))
        #expect(back.alertTimeout == 45 && back.allowUnanswered)
    }
}

@Suite("Routing and priority") struct RoutingTests {
    typealias F = Fx
    private let nodeRef = AppMatcher.app(AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path))

    private func routed(_ rule: Rule, via target: RouteTarget? = .interface(name: "en0"), ifUnavailable: RouteUnavailable? = nil,
                        serviceClass: ServiceClass? = nil) -> Rule {
        var rule = rule
        rule.routeVia = target
        rule.routeIfUnavailable = ifUnavailable
        rule.serviceClass = serviceClass
        return rule
    }

    private func engine(_ rules: [Rule], routing: Bool = true, order: [UUID]? = nil, monitorOnly: Bool = false,
                        pause: FilterPause? = nil, blocklists: [Blocklist] = [], linkFallbacks: Set<UUID> = []) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], blocklists: blocklists, mode: .alert,
                                                     pause: pause, monitorOnly: monitorOnly, order: order)
        configuration.routingEnabled = routing
        configuration.linkFallbacks = linkFallbacks
        return RuleEngine(configuration)
    }

    private func node(host: String? = "api.example.com", ip: String? = "203.0.113.9", transport: TransportProtocol = .tcp) -> ConnectionRequest {
        F.req(F.node, host: host, ip: ip, transport: transport)
    }

    @Test func oldRulesDecodeWithoutARouteAndNewOnesKeepIt() throws {
        let plain = F.rule(.allow, app: nodeRef)
        let back = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(plain))
        #expect(back.routeVia == nil && back.routeIfUnavailable == nil && back.serviceClass == nil)
        for target in [RouteTarget.interface(name: "en7"), .socks5(host: "10.0.0.2", port: 1080), .httpConnect(host: "proxy.example", port: 8080)] {
            let rule = routed(plain, via: target, ifUnavailable: .block, serviceClass: .background)
            let read = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule))
            #expect(read.routeVia == target && read.routeIfUnavailable == .block && read.serviceClass == .background)
        }
    }

    @Test func aRouteKindFromALaterVersionStillLoadsAndIsNeverUsable() throws {
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(F.rule(.allow, app: nodeRef))) as! [String: Any]
        json["routeVia"] = ["kind": "tunnel", "service": "Work VPN"]
        json["routeIfUnavailable"] = "somethingNew"
        json["serviceClass"] = "ultraLowLatency"
        let rule = try JSONDecoder().decode(Rule.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(rule.routeVia == .unsupported(kind: "tunnel"))
        #expect(rule.routeIfUnavailable == nil && rule.serviceClass == nil)
        #expect(!RuleValidator.validate(rule).isEmpty)
        let decision = RouteDecision(target: rule.routeVia)
        #expect(decision.plan(for: .tcp, availableInterfaces: ["en0"]) == .direct)
        #expect(RouteDecision(target: rule.routeVia, ifUnavailable: .block).plan(for: .tcp, availableInterfaces: []) == .block)
    }

    @Test func linkFallbackMovesNewConnectionsOnlyWhileItIsInUse() {
        var rule = routed(F.rule(.allow, app: nodeRef))
        rule.routeFallback = RouteFallback(interface: "en14")
        let before = RoutingTable.route(for: node(), in: engine([rule]))
        #expect(before?.target == .interface(name: "en0"))
        let during = RoutingTable.route(for: node(), in: engine([rule], linkFallbacks: [rule.id]))
        #expect(during?.target == .interface(name: "en14") && during?.primaryTarget == .interface(name: "en0"))
        #expect(during?.routeRuleID == rule.id)
        if let before { #expect(!RoutingTable.shouldEnd(node(), relayedWith: before, in: engine([rule], linkFallbacks: [rule.id]))) }
        if let during { #expect(!RoutingTable.shouldEnd(node(), relayedWith: during, in: engine([rule]))) }
        var edited = rule
        edited.routeVia = .interface(name: "en7")
        if let before { #expect(RoutingTable.shouldEnd(node(), relayedWith: before, in: engine([edited]))) }
        #expect(during?.plan(for: .tcp, availableInterfaces: ["en0"]) == .relay(RelaySpec(target: .interface(name: "en0"), serviceClass: nil, fallsBackDirect: true)))
        #expect(during?.plan(for: .tcp, availableInterfaces: ["en0", "en14"]) == .relay(RelaySpec(target: .interface(name: "en14"), serviceClass: nil, fallsBackDirect: true)))
    }

    @Test func aFallbackNeedsAnInterfaceRouteAndAValidFallback() {
        var rule = routed(F.rule(.allow, app: nodeRef))
        rule.routeFallback = RouteFallback(interface: "en14")
        #expect(rule.linkFallback != nil)
        var same = rule; same.routeFallback = RouteFallback(interface: "en0")
        #expect(same.linkFallback == nil)
        var proxy = routed(F.rule(.allow, app: nodeRef), via: .socks5(host: "10.0.0.2", port: 1080)); proxy.routeFallback = RouteFallback(interface: "en14")
        #expect(proxy.linkFallback == nil)
        var none = rule; none.routeFallback = RouteFallback(interface: "en14", maxLatencyMilliseconds: nil, maxLossPercent: nil)
        #expect(none.linkFallback == nil)
        let back = try? JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule))
        #expect(back?.routeFallback == rule.routeFallback)
        #expect(Self.fingerprint([rule]) != Self.fingerprint([routed(F.rule(.allow, app: nodeRef))]))
    }

    private static func fingerprint(_ rules: [Rule]) -> Int {
        RuleEngine.Configuration(rules: rules, groups: [F.group]).fingerprint
    }

    @Test func theTitleSaysTheRouteInWords() {
        let base = F.rule(.allow, app: nodeRef)
        #expect(routed(base).title().hasSuffix("any server via en0"))
        #expect(routed(base, ifUnavailable: .block).title().hasSuffix("via en0 only"))
        #expect(routed(base, via: .socks5(host: "10.0.0.2", port: 1080)).title().hasSuffix("via SOCKS5 proxy 10.0.0.2:1080"))
        #expect(routed(base, via: nil, serviceClass: .background).title().hasSuffix("with Background priority"))
        let full = routed(base, ifUnavailable: .block, serviceClass: .interactiveVoice).title()
        #expect(!["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"].contains { full.contains($0) })
    }

    @Test func nothingIsRoutedWhileRoutingIsOffOrNoRuleAsks() {
        let rule = routed(F.rule(.allow, app: nodeRef))
        #expect(RoutingTable.route(for: node(), in: engine([rule], routing: false)) == nil)
        #expect(RoutingTable.route(for: node(), in: engine([F.rule(.allow, app: nodeRef)])) == nil)
        #expect(RoutingTable.plan(for: node(), in: engine([rule], routing: false), availableInterfaces: ["en0"], relaysOpen: 0) == .direct)
    }

    @Test func aDeniedOrPausedConnectionIsNeverRouted() {
        let rule = routed(F.rule(.allow, app: nodeRef))
        let deny = F.rule(.deny, app: nodeRef, server: .host("api.example.com"))
        #expect(RoutingTable.route(for: node(), in: engine([rule, deny])) == nil)
        let list = F.blocklist(["api.example.com"])
        #expect(RoutingTable.route(for: node(), in: engine([rule], blocklists: [list])) == nil)
        #expect(RoutingTable.route(for: node(), in: engine([rule], pause: FilterPause(until: nil))) == nil)
        #expect(RoutingTable.route(for: node(), in: engine([rule, deny], monitorOnly: true))?.target == .interface(name: "en0"))
        #expect(RoutingTable.route(for: F.req(F.node, direction: .incoming), in: engine([rule])) == nil)
    }

    @Test func theBroadRuleKeepsItsRouteWhenAlertsMakeSpecificOnes() {
        let broad = routed(F.rule(.allow, app: nodeRef))
        let specific = F.rule(.allow, app: nodeRef, server: .host("api.example.com"), port: .single(443))
        let decision = RoutingTable.route(for: node(), in: engine([broad, specific]))
        #expect(decision?.target == .interface(name: "en0"))
        #expect(decision?.routeRuleID == broad.id)
    }

    @Test func theMostSpecificRouteWinsAndTiesGoToTheEarlierRule() {
        let broad = routed(F.rule(.allow, app: nodeRef), via: .interface(name: "en0"))
        let narrow = routed(F.rule(.allow, app: nodeRef, server: .domain("example.com")), via: .interface(name: "en7"))
        #expect(RoutingTable.route(for: node(), in: engine([broad, narrow]))?.target == .interface(name: "en7"))
        let first = routed(F.rule(.allow, app: nodeRef), via: .interface(name: "en1"))
        let second = routed(F.rule(.allow, app: nodeRef), via: .interface(name: "en2"))
        #expect(RoutingTable.route(for: node(), in: engine([first, second]))?.target == .interface(name: "en1"))
        #expect(RoutingTable.route(for: node(), in: engine([second, first]))?.target == .interface(name: "en2"))
        #expect(RoutingTable.route(for: node(), in: engine([broad, narrow], order: [broad.id, narrow.id]))?.target == .interface(name: "en0"))
    }

    @Test func routeAndClassComeFromTheirOwnRules() {
        let route = routed(F.rule(.allow, app: nodeRef), via: .interface(name: "en7"), ifUnavailable: .block)
        let priority = routed(F.rule(.allow, app: nodeRef, server: .host("api.example.com")), via: nil, serviceClass: .background)
        let decision = RoutingTable.route(for: node(), in: engine([route, priority]))
        #expect(decision == RouteDecision(target: .interface(name: "en7"), ifUnavailable: .block, serviceClass: .background,
                                          routeRuleID: route.id, classRuleID: priority.id))
        let denyRoute = routed(F.rule(.ask, app: nodeRef), via: .interface(name: "en7"))
        #expect(RoutingTable.route(for: node(), in: engine([denyRoute, F.rule(.allow)])) == nil)
    }

    @Test func tidyingNeverCallsARoutingRuleRedundant() {
        #expect(!RuleAnalyzer.includes(F.rule(.allow), routed(F.rule(.allow, app: nodeRef))))
        #expect(!RuleAnalyzer.includes(F.rule(.allow), routed(F.rule(.allow, app: nodeRef), via: nil, serviceClass: .background)))
    }

    @Test func aMissingInterfaceGoesDirectUnlessTheRuleBlocks() {
        let direct = RouteDecision(target: .interface(name: "en7"))
        #expect(direct.plan(for: .tcp, availableInterfaces: ["en7"]) == .relay(RelaySpec(target: .interface(name: "en7"), serviceClass: nil, fallsBackDirect: true)))
        #expect(direct.plan(for: .tcp, availableInterfaces: ["en0"]) == .direct)
        let kill = RouteDecision(target: .interface(name: "en7"), ifUnavailable: .block)
        #expect(kill.plan(for: .tcp, availableInterfaces: ["en0"]) == .block)
        #expect(kill.plan(for: .quic, availableInterfaces: ["en7"]) == .relay(RelaySpec(target: .interface(name: "en7"), serviceClass: nil, fallsBackDirect: false)))
        let classed = RouteDecision(target: .interface(name: "en7"), serviceClass: .background)
        #expect(classed.plan(for: .tcp, availableInterfaces: []) == .relay(RelaySpec(target: nil, serviceClass: .background, fallsBackDirect: true)))
    }

    @Test func proxiesCarryTCPOnly() {
        let socks = RouteDecision(target: .socks5(host: "10.0.0.2", port: 1080))
        #expect(socks.plan(for: .udp, availableInterfaces: []) == .direct)
        #expect(socks.plan(for: .tcp, availableInterfaces: []) == .relay(RelaySpec(target: .socks5(host: "10.0.0.2", port: 1080), serviceClass: nil, fallsBackDirect: true)))
        #expect(RouteDecision(target: .httpConnect(host: "proxy.example", port: 8080), ifUnavailable: .block).plan(for: .quic, availableInterfaces: []) == .block)
        #expect(RouteTarget.socks5(host: "10.0.0.2", port: 0).problem != nil)
        #expect(RouteTarget.interface(name: "en0; rm").problem != nil)
    }

    @Test func aFullRelayFollowsTheFallback() {
        let rule = routed(F.rule(.allow, app: nodeRef), ifUnavailable: .block)
        #expect(RoutingTable.plan(for: node(), in: engine([rule]), availableInterfaces: ["en0"], relaysOpen: RoutingTable.maxRelays) == .block)
        let soft = routed(F.rule(.allow, app: nodeRef))
        #expect(RoutingTable.plan(for: node(), in: engine([soft]), availableInterfaces: ["en0"], relaysOpen: RoutingTable.maxRelays) == .direct)
    }

    @Test func relayedFlowsEndWhenTheirRouteChanges() {
        let rule = routed(F.rule(.allow, app: nodeRef))
        let before = engine([rule])
        let decision = RoutingTable.route(for: node(), in: before)!
        #expect(!RoutingTable.shouldEnd(node(), relayedWith: decision, in: before))
        #expect(RoutingTable.shouldEnd(node(), relayedWith: decision, in: engine([routed(rule, via: .interface(name: "en7"))])))
        #expect(RoutingTable.shouldEnd(node(), relayedWith: decision, in: engine([rule], routing: false)))
        #expect(RoutingTable.shouldEnd(node(), relayedWith: decision, in: engine([routed(rule, ifUnavailable: .block)])))
    }

    @Test func theDataLimitAndCallModeLeaveOpenRelaysAlone() {
        let rule = routed(F.rule(.allow, app: nodeRef))
        let decision = RoutingTable.route(for: node(), in: engine([rule]), now: F.t0)!
        var limited = engine([rule]).configuration
        limited.dataLimited = [AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)]
        limited.dataLimitUntil = F.t0.addingTimeInterval(3_600)
        #expect(RoutingTable.route(for: node(), in: RuleEngine(limited), now: F.t0) == nil)
        #expect(!RoutingTable.shouldEnd(node(), relayedWith: decision, in: RuleEngine(limited), now: F.t0))
        var call = engine([rule]).configuration
        call.callMode = true
        call.callModeApps = limited.dataLimited
        #expect(RoutingTable.route(for: node(), in: RuleEngine(call), now: F.t0) == nil)
        #expect(!RoutingTable.shouldEnd(node(), relayedWith: decision, in: RuleEngine(call), now: F.t0))
    }

    @Test func aBroadVPNRouteHoldsUnderAHostRule() throws {
        let service = "6A1F3C2E-0B7D-4E59-9C1A-2B3D4E5F6071"
        let broad = routed(F.rule(.allow, app: nodeRef), via: .vpn(serviceID: service), ifUnavailable: .block)
        let host = F.rule(.allow, app: nodeRef, server: .host("api.example.com"))
        var configuration = engine([broad, host]).configuration
        configuration.vpnKillSwitch = true
        configuration.routeViaVPN = true
        let e = RuleEngine(configuration)
        let vpn = VPNRouting(services: VPNServices([VPNService(id: service, name: "Work", interface: "utun4")]), clients: [])
        let admission = try #require(RoutingTable.throughVPN(node(), in: e, vpn: vpn, proxyActive: true))
        #expect(admission.rule == broad.id)
        let verdict = e.evaluate(admission.request)
        #expect(verdict.action == .allow && verdict.matchedRuleID == host.id)
        #expect(RoutingTable.route(for: node(), in: e, vpn: vpn)?.routeRuleID == broad.id)
    }

    @Test func aRelayToAKnownNetworkEndsWhenTheProfileLosesIt() {
        let profile = UUID()
        let hotspot = NetworkSignature(subnet: CIDR("172.20.10.0/28")!, gatewayMAC: "2a:49:e9:92:88:64")!
        let rule = routed(F.rule(.allow, app: nodeRef), via: .profileNetwork(profileID: profile), ifUnavailable: .block)
        func bound(_ networks: [UUID: Set<NetworkSignature>]) -> RuleEngine {
            var c = engine([rule]).configuration
            c.routeNetworks = networks
            return RuleEngine(c)
        }
        let decision = RoutingTable.route(for: node(), in: bound([profile: [hotspot]]))!
        #expect(!RoutingTable.shouldEnd(node(), relayedWith: decision, requiredNetworks: [hotspot], in: bound([profile: [hotspot]])))
        #expect(RoutingTable.shouldEnd(node(), relayedWith: decision, requiredNetworks: [hotspot], in: bound([:])))
    }

    @Test func theOneParameterBuilderSetsClassNagleAndProxy() throws {
        let tcp = try RelayParameters.make(RelaySpec(target: nil, serviceClass: .interactiveVoice, fallsBackDirect: true), transport: .tcp, interface: nil).get()
        #expect(tcp.serviceClass == .interactiveVoice)
        #expect((tcp.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options)?.noDelay == true)
        let udp = try RelayParameters.make(RelaySpec(target: nil, serviceClass: nil, fallsBackDirect: true), transport: .udp, interface: nil).get()
        #expect(udp.serviceClass == .bestEffort)
        #expect(throws: RelayParameters.Problem.interfaceMissing) {
            try RelayParameters.make(RelaySpec(target: .interface(name: "en7"), serviceClass: nil, fallsBackDirect: true), transport: .tcp, interface: nil).get()
        }
        #expect(throws: RelayParameters.Problem.unusableTarget) {
            try RelayParameters.make(RelaySpec(target: .socks5(host: "10.0.0.2", port: 1080), serviceClass: nil, fallsBackDirect: true), transport: .udp, interface: nil).get()
        }
        _ = try RelayParameters.make(RelaySpec(target: .httpConnect(host: "proxy.example", port: 8080), serviceClass: nil, fallsBackDirect: true), transport: .tcp, interface: nil).get()
    }

    @Test func aRouteWithoutAKindOrOfAnotherShapeStillLoads() throws {
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(F.rule(.allow, app: nodeRef))) as! [String: Any]
        for odd: Any in [["name": "en0"], ["kind": 7], "en0", [1, 2]] {
            json["routeVia"] = odd
            let rule = try JSONDecoder().decode(Rule.self, from: JSONSerialization.data(withJSONObject: json))
            #expect(rule.routeVia == .unsupported(kind: ""))
            #expect(rule.condition.app == nodeRef)
        }
    }

    @Test func loopbackIsNeverRouted() {
        let rule = routed(F.rule(.allow, app: nodeRef), ifUnavailable: .block)
        #expect(RoutingTable.route(for: node(host: "localhost", ip: "127.0.0.1"), in: engine([rule])) == nil)
        #expect(RoutingTable.route(for: node(host: nil, ip: "::1"), in: engine([rule])) == nil)
        var looped = node()
        looped.interface = NetworkInterface(name: "lo0", kind: .loopback)
        #expect(RoutingTable.route(for: looped, in: engine([rule])) == nil)
        #expect(RoutingTable.route(for: node(), in: engine([rule]))?.target == .interface(name: "en0"))
    }

    @Test func aClassAloneIsNotRelayedForUDP() {
        let classed = RouteDecision(serviceClass: .interactiveVoice)
        #expect(classed.plan(for: .udp, availableInterfaces: []) == .direct)
        #expect(classed.plan(for: .quic, availableInterfaces: []) == .direct)
        #expect(classed.plan(for: .tcp, availableInterfaces: []) == .relay(RelaySpec(target: nil, serviceClass: .interactiveVoice, fallsBackDirect: true)))
        let routedClass = RouteDecision(target: .interface(name: "en7"), serviceClass: .interactiveVoice)
        #expect(routedClass.plan(for: .udp, availableInterfaces: []) == .direct)
        #expect(routedClass.plan(for: .udp, availableInterfaces: ["en7"])
                == .relay(RelaySpec(target: .interface(name: "en7"), serviceClass: .interactiveVoice, fallsBackDirect: true)))
    }

    @Test func aKillSwitchOnTheNameTheSystemKnowsHolds() {
        let allow = F.rule(.allow, app: nodeRef)
        let kill = routed(F.rule(.allow, app: nodeRef, server: .host("evil.example")), ifUnavailable: .block)
        let rules = engine([allow, kill])
        let claimed = node(host: "claimed.example")
        #expect(RoutingTable.route(for: claimed, alternativeHost: nil, in: rules).decision == nil)
        let held = RoutingTable.route(for: claimed, alternativeHost: .some("evil.example"), in: rules)
        #expect(held.decision?.ifUnavailable == .block && held.request.host == "evil.example")
        let named = RoutingTable.route(for: node(host: "evil.example"), alternativeHost: .some(nil), in: rules)
        #expect(named.decision?.ifUnavailable == .block && named.request.host == "evil.example")
    }

    @Test func aDeclinedConnectionEndsOnlyForAKillSwitch() {
        let soft = routed(F.rule(.allow, app: nodeRef))
        #expect(!RoutingTable.shouldEndUnrelayed(node(), in: engine([soft])))
        #expect(RoutingTable.shouldEndUnrelayed(node(), in: engine([routed(soft, ifUnavailable: .block)])))
        #expect(!RoutingTable.shouldEndUnrelayed(node(), in: engine([routed(soft, ifUnavailable: .block)], routing: false)))
        #expect(!RoutingTable.shouldEndUnrelayed(node(), in: engine([routed(soft, via: nil, ifUnavailable: .block, serviceClass: .background)])))
    }

    @Test func theLinkSwitchDropsNoDestinationOfAnOpenUdpFlowOfTheSameRule() throws {
        var rule = routed(F.rule(.allow, app: nodeRef), ifUnavailable: .block)
        rule.routeFallback = RouteFallback(interface: "en14")
        let primary = try #require(RoutingTable.route(for: node(), in: engine([rule])))
        let fallback = try #require(RoutingTable.route(for: node(), in: engine([rule], linkFallbacks: [rule.id])))
        let (en0, en14) = (RouteTarget.interface(name: "en0"), RouteTarget.interface(name: "en14"))
        #expect(!RoutingTable.allowsDatagram(to: primary, relayTarget: en14))
        #expect(RoutingTable.allowsDatagram(to: primary, relayTarget: en14, openedBy: fallback))
        #expect(RoutingTable.keepsDatagramPath(.itself, decision: fallback, relayTarget: en0, openedBy: primary))
        #expect(!RoutingTable.allowsDatagram(to: primary, relayTarget: nil, openedBy: fallback))
        let strict = routed(F.rule(.allow, app: nodeRef), ifUnavailable: .block)
        let other = try #require(RoutingTable.route(for: node(), in: engine([strict])))
        #expect(!RoutingTable.allowsDatagram(to: other, relayTarget: en14, openedBy: fallback))
    }

    @Test func aDatagramToAnotherDestinationRespectsItsKillSwitch() {
        let en7 = RouteTarget.interface(name: "en7")
        #expect(RoutingTable.allowsDatagram(to: nil, relayTarget: nil))
        #expect(RoutingTable.allowsDatagram(to: RouteDecision(target: en7), relayTarget: nil))
        #expect(!RoutingTable.allowsDatagram(to: RouteDecision(target: en7, ifUnavailable: .block), relayTarget: nil))
        #expect(!RoutingTable.allowsDatagram(to: RouteDecision(target: en7, ifUnavailable: .block), relayTarget: .interface(name: "en0")))
        #expect(RoutingTable.allowsDatagram(to: RouteDecision(target: en7, ifUnavailable: .block), relayTarget: en7))
    }

    @Test func anExpiringTimedRuleIsNoticed() {
        let timed = routed(F.rule(.allow, app: nodeRef, lifetime: .until(F.t0.addingTimeInterval(10))))
        let rules = engine([timed])
        #expect(rules.moved(since: F.t0, now: F.t0 + 15) == [.timedRule, .route])
        #expect(rules.moved(since: F.t0 + 15, now: F.t0 + 20) == [])
        #expect(engine([timed], routing: false).moved(since: F.t0, now: F.t0 + 15) == [.timedRule])
    }

    @Test func routingSurvivesInThePushedConfiguration() throws {
        var configuration = RuleEngine.Configuration()
        configuration.routingEnabled = true
        configuration.callMode = true
        configuration.callModeApps = [AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)]
        let read = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(configuration))
        #expect(read.routingEnabled && read.callMode && read.callModeApps.count == 1)
        let old = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(RuleEngine.Configuration()))
        #expect(!old.routingEnabled && !old.callMode)
        var changed = configuration
        changed.rules = [routed(F.rule(.allow, app: nodeRef))]
        var moved = changed
        moved.rules[0].routeVia = .interface(name: "en7")
        #expect(changed.fingerprint != moved.fingerprint)
    }
}

@Suite("Call or game mode") struct CallModeTests {
    typealias F = Fx
    private let backup = AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)

    private func verdict(_ rules: [Rule] = [], on: Bool = true, request: ConnectionRequest = Fx.req(Fx.node),
                         monitorOnly: Bool = false) -> Verdict {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], mode: .silentAllow, monitorOnly: monitorOnly)
        configuration.callMode = on
        configuration.callModeApps = [backup]
        return RuleEngine(configuration).evaluate(request)
    }

    @Test func newConnectionsOfChosenApplicationsAreDeniedWhileItIsOn() {
        let allowAll = F.rule(.allow, app: .app(backup))
        let held = verdict([allowAll])
        #expect(held.action == .deny && held.source == .callMode)
        #expect(held.reason.contains("node"))
        #expect(verdict([allowAll], on: false).action == .allow)
        #expect(verdict(request: F.req(F.slack)).action == .allow)
        #expect(verdict(request: F.req(F.node, direction: .incoming)).source != .callMode)
        #expect(verdict(request: ConnectionRequest(app: F.node, host: nil, ip: "127.0.0.1", port: 8080, interface: .loopback)).action == .allow)
        let watched = verdict(monitorOnly: true)
        #expect(watched.action == .allow && watched.wouldHave == .deny && watched.source == .callMode)
    }
}

@Suite("Data limit verdict and speed limit routing") struct LimitEngineTests {
    typealias F = Fx
    private let nodeRef = AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)
    private var until: Date { F.t0.addingTimeInterval(3 * 3600) }

    private func configuration(rules: [Rule] = [], limited: Bool = true, until: Date? = nil, pause: FilterPause? = nil,
                               monitorOnly: Bool = false, lockdown: Bool = false) -> RuleEngine.Configuration {
        var c = RuleEngine.Configuration(rules: rules, groups: [F.group], mode: .silentAllow, pause: pause, lockdown: lockdown, monitorOnly: monitorOnly)
        c.dataLimited = limited ? [nodeRef] : []
        c.dataLimitUntil = until ?? self.until
        return c
    }
    private func verdict(_ c: RuleEngine.Configuration, request: ConnectionRequest = F.req(F.node)) -> Verdict {
        RuleEngine(c).evaluate(request, now: F.t0)
    }

    @Test func anOverLimitApplicationIsBlockedEvenByItsAllowRules() {
        let allow = F.rule(.allow, app: .app(nodeRef), server: .host("wss-primary.slack.com"))
        let v = verdict(configuration(rules: [allow]))
        #expect(v.action == .deny && v.source == .dataLimit)
        #expect(v.reason.hasPrefix("Data limit reached"))
        #expect(verdict(configuration(rules: [allow], limited: false)).action == .allow)
    }

    @Test func otherApplicationsIncomingAndLoopbackAreLeftAlone() {
        let c = configuration()
        #expect(verdict(c, request: F.req(F.slack)).action == .allow)
        #expect(verdict(c, request: F.req(F.node, direction: .incoming)).source != .dataLimit)
        #expect(verdict(c, request: ConnectionRequest(app: F.node, host: nil, ip: "127.0.0.1", port: 8080, interface: .loopback)).action == .allow)
    }

    @Test func theBlockEndsAtItsExpiryAndAWrongExpiryBlocksNothing() {
        #expect(verdict(configuration(until: F.t0)).action == .allow)
        #expect(verdict(configuration(until: F.t0.addingTimeInterval(-60))).action == .allow)
        #expect(verdict(configuration(until: F.t0.addingTimeInterval(3 * 86_400))).action == .allow)
        var open = configuration()
        open.dataLimitUntil = nil
        #expect(verdict(open).action == .allow)
    }

    @Test func pauseAndTheFilterBeingOffLiftItAndMonitoringOnlyReportsIt() {
        #expect(verdict(configuration(pause: FilterPause(until: nil))).source == .paused)
        var off = configuration()
        off.filterEnabled = false
        #expect(verdict(off).source == .filterDisabled)
        let watched = verdict(configuration(monitorOnly: true))
        #expect(watched.action == .allow && watched.wouldHave == .deny && watched.source == .dataLimit)
        #expect(verdict(configuration(lockdown: true)).source == .dataLimit)
    }

    @Test func callModeComesBeforeIt() {
        var c = configuration()
        c.callMode = true
        c.callModeApps = [nodeRef]
        #expect(verdict(c).source == .callMode)
    }

    @Test func theConfigurationCarriesLimitsAndOldOnesHaveNone() throws {
        var c = configuration()
        c.speedLimits = [SpeedLimit(app: nodeRef, downBytesPerSecond: 500_000, upBytesPerSecond: 100_000)]
        let encoder = JSONEncoder()
        let read = try JSONDecoder().decode(RuleEngine.Configuration.self, from: encoder.encode(c))
        #expect(read.dataLimited == [nodeRef] && read.dataLimitUntil == until && read.speedLimits == c.speedLimits)
        let old = try JSONDecoder().decode(RuleEngine.Configuration.self, from: encoder.encode(RuleEngine.Configuration()))
        #expect(old.dataLimited.isEmpty && old.dataLimitUntil == nil && old.speedLimits.isEmpty)
        var changed = c
        changed.speedLimits[0].downBytesPerSecond = 1
        #expect(c.fingerprint != changed.fingerprint)
        var moved = c
        moved.dataLimitUntil = until.addingTimeInterval(60)
        #expect(c.fingerprint != moved.fingerprint)
    }


    private func routing(_ limits: [SpeedLimit], rules: [Rule] = []) -> RuleEngine {
        var c = RuleEngine.Configuration(rules: rules, groups: [F.group], mode: .silentAllow)
        c.routingEnabled = true
        c.speedLimits = limits
        return RuleEngine(c)
    }
    private func node(transport: TransportProtocol = .tcp) -> ConnectionRequest { F.req(F.node, host: "api.example.com", transport: transport) }

    @Test func aSpeedLimitPacesTcpAndQuicAndLeavesOtherUdpAlone() {
        let limit = SpeedLimit(app: nodeRef, downBytesPerSecond: 100_000)
        let engine = routing([limit])
        #expect(engine.hasRelayRules)
        let tcp = RoutingTable.route(for: node(), in: engine)
        #expect(tcp?.speedLimit == limit)
        guard case .relay(let spec) = RoutingTable.plan(tcp, transport: .tcp, availableInterfaces: [], relaysOpen: 0) else {
            Issue.record("a TCP flow with a speed limit is relayed"); return
        }
        #expect(spec.speedLimit == limit && spec.target == nil && spec.fallsBackDirect)
        guard case .relay(let quic) = RoutingTable.plan(for: node(transport: .quic), in: engine, availableInterfaces: [], relaysOpen: 0) else {
            Issue.record("a QUIC flow with a speed limit is relayed"); return
        }
        #expect(quic.speedLimit == limit && quic.target == nil && quic.fallsBackDirect)
        #expect(RoutingTable.route(for: node(transport: .udp), in: engine) == nil)
    }

    @Test func otherUdpIsPacedOnlyWhenChosenAndNeverMulticastOrBroadcast() {
        let limit = SpeedLimit(app: nodeRef, downBytesPerSecond: 100_000, includesOtherUDP: true)
        let engine = routing([limit])
        guard case .relay(let spec) = RoutingTable.plan(for: node(transport: .udp), in: engine, availableInterfaces: [], relaysOpen: 0) else {
            Issue.record("a UDP flow is relayed when the limit includes it"); return
        }
        #expect(spec.speedLimit == limit)
        for ip in ["224.0.0.251", "ff02::fb", "255.255.255.255"] {
            #expect(RoutingTable.route(for: F.req(F.node, host: nil, ip: ip, port: 5353, transport: .udp), in: engine) == nil)
        }
        var subnet = F.req(F.node, host: nil, ip: "192.168.1.255", port: 137, transport: .udp)
        subnet.onSubnetBroadcast = true
        #expect(RoutingTable.route(for: subnet, in: engine) == nil)
    }

    @Test func aRoutedUdpFlowOutsideTheLimitIsRelayedUnpacedAndOutlivesALimitChange() {
        var rule = F.rule(.allow, app: .app(nodeRef))
        rule.routeVia = .interface(name: "en0")
        let engine = routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)], rules: [rule])
        let decision = RoutingTable.route(for: node(transport: .udp), in: engine)
        guard case .relay(let spec) = RoutingTable.plan(decision, transport: .udp, availableInterfaces: ["en0"], relaysOpen: 0) else {
            Issue.record("relayed"); return
        }
        #expect(spec.target == .interface(name: "en0") && spec.speedLimit == nil)
        #expect(!RoutingTable.shouldEnd(node(transport: .udp), relayedWith: decision!, in: routing([], rules: [rule])))
    }

    @Test func aPacedQuicFlowEndsWhenItsRatesOrRulesChangeAndNotForTheUdpChoice() throws {
        func limit(_ rate: Int, udp: Bool = false) -> SpeedLimit { SpeedLimit(app: nodeRef, downBytesPerSecond: rate, includesOtherUDP: udp) }
        let quic = node(transport: .quic)
        let decision = try #require(RoutingTable.route(for: quic, in: routing([limit(1_000)])))
        #expect(!RoutingTable.shouldEnd(quic, relayedWith: decision, in: routing([limit(1_000)])))
        #expect(!RoutingTable.shouldEnd(quic, relayedWith: decision, in: routing([limit(1_000, udp: true)])))
        #expect(RoutingTable.shouldEnd(quic, relayedWith: decision, in: routing([limit(2_000)])))
        #expect(RoutingTable.shouldEnd(quic, relayedWith: decision, in: routing([])))
        #expect(RoutingTable.shouldEnd(quic, relayedWith: decision, in: routing([limit(1_000)], rules: [F.rule(.deny, app: .app(nodeRef))])))
        let udp = node(transport: .udp)
        let paced = try #require(RoutingTable.route(for: udp, in: routing([limit(1_000, udp: true)])))
        #expect(RoutingTable.shouldEnd(udp, relayedWith: paced, in: routing([limit(1_000)])))
    }

    @Test func pacedDatagramsLeaveHalfTheRelaysToOthersAndLoopbackIsNeverPaced() {
        let engine = routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000, includesOtherUDP: true)])
        let half = RoutingTable.maxRelays / 2
        for transport in [TransportProtocol.quic, .udp] {
            #expect(RoutingTable.plan(for: node(transport: transport), in: engine, availableInterfaces: [], relaysOpen: half) == .direct)
            #expect(RoutingTable.plan(for: node(transport: transport), in: engine, availableInterfaces: [], relaysOpen: half - 1) != .direct)
        }
        #expect(RoutingTable.plan(for: node(), in: engine, availableInterfaces: [], relaysOpen: half) != .direct)
        #expect(RoutingTable.route(for: F.req(F.node, host: nil, ip: "127.0.0.1", port: 9_000, transport: .udp), in: engine) == nil)
    }

    @Test func aPacedQuicFlowKeepsTheKillSwitchOfAProxyRoute() {
        for (choice, isBlocked) in [(RouteUnavailable.direct, false), (.block, true)] {
            var rule = F.rule(.allow, app: .app(nodeRef))
            rule.routeVia = .socks5(host: "192.0.2.1", port: 1_080)
            rule.routeIfUnavailable = choice
            let plan = RoutingTable.plan(for: node(transport: .quic), in: routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)], rules: [rule]),
                                         availableInterfaces: [], relaysOpen: 0)
            if case .relay(let spec) = plan { #expect(!isBlocked && spec.target == nil && spec.speedLimit != nil) } else { #expect(isBlocked && plan == .block) }
        }
    }

    @Test func aServiceClassAloneStillLeavesQuicDirect() {
        var rule = F.rule(.allow, app: .app(nodeRef))
        rule.serviceClass = .background
        #expect(RoutingTable.plan(for: node(transport: .quic), in: routing([], rules: [rule]), availableInterfaces: [], relaysOpen: 0) == .direct)
    }

    @Test func limitsHoldOnlyForTheirApplicationAndOnlyWhileRoutingIsOn() {
        let engine = routing([SpeedLimit(app: nodeRef, upBytesPerSecond: 1_000)])
        #expect(RoutingTable.route(for: F.req(F.slack), in: engine) == nil)
        var off = engine.configuration
        off.routingEnabled = false
        #expect(RoutingTable.route(for: node(), in: RuleEngine(off)) == nil)
        #expect(routing([SpeedLimit(app: nodeRef)]).hasRelayRules == false)
    }

    @Test func onlyAnEnabledRouteThatBlocksWhenUnavailableIsAKillSwitch() {
        var route = F.rule(.allow, app: .app(nodeRef))
        route.routeVia = .interface(name: "en0")
        #expect(!routing([], rules: [route]).hasKillSwitchRoutes)
        route.routeIfUnavailable = .block
        #expect(routing([], rules: [route]).hasKillSwitchRoutes)
        route.isEnabled = false
        #expect(!routing([], rules: [route]).hasKillSwitchRoutes)
        #expect(!routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)]).hasKillSwitchRoutes)
    }

    @Test func anUnidentifiedConnectionIsHeldOnlyWhereAKillSwitchCouldMatchItsDestination() {
        var route = F.rule(.allow, app: .app(nodeRef), port: .single(443))
        route.routeVia = .interface(name: "en0")
        route.routeIfUnavailable = .block
        let engine = routing([], rules: [route])
        let unknown = AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")
        #expect(RoutingTable.killSwitchForUnknownProgram(F.req(unknown, host: "api.example.com"), in: engine)?.id == route.id)
        #expect(RoutingTable.killSwitchForUnknownProgram(F.req(unknown, host: "api.example.com", port: 22), in: engine) == nil)
        var soft = route
        soft.routeIfUnavailable = .direct
        #expect(RoutingTable.killSwitchForUnknownProgram(F.req(unknown, host: "api.example.com"), in: routing([], rules: [soft])) == nil)
    }

    @Test func anUnidentifiedConnectionWithoutANameIsHeldByANameKillSwitch() {
        var route = F.rule(.allow, app: .app(nodeRef), server: .domain("example.com"))
        route.routeVia = .interface(name: "en0")
        route.routeIfUnavailable = .block
        let engine = routing([], rules: [route])
        let unknown = AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")
        #expect(RoutingTable.killSwitchForUnknownProgram(F.req(unknown, host: nil), in: engine)?.id == route.id)
        #expect(RoutingTable.killSwitchForUnknownProgram(F.req(unknown, host: "other.test"), in: engine) == nil)
        #expect(RoutingTable.killSwitchForUnknownProgram(F.req(unknown, host: "other.test"), alternativeHost: "api.example.com", in: engine)?.id == route.id)
        var byAddress = route
        byAddress.condition.server = .cidr(CIDR("198.51.100.0/24")!)
        #expect(RoutingTable.killSwitchForUnknownProgram(F.req(unknown, host: nil), in: routing([], rules: [byAddress])) == nil)
        var onWired = route
        onWired.condition.interface = .kind(.ethernet)
        let unknownInterface = NetworkInterface(name: RoutingTable.unknownInterface, kind: .other)
        let request = ConnectionRequest(app: unknown, host: nil, ip: "203.0.113.24", port: 443, transport: .tcp, interface: unknownInterface)
        #expect(RoutingTable.killSwitchForUnknownProgram(request, in: routing([], rules: [onWired]))?.id == route.id)
    }

    @Test func aDeniedFlowIsNeverRelayedForItsLimit() {
        let deny = F.rule(.deny, app: .app(nodeRef))
        #expect(RoutingTable.route(for: node(), in: routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)], rules: [deny])) == nil)
        var c = routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)]).configuration
        c.dataLimited = [nodeRef]
        c.dataLimitUntil = until
        #expect(RoutingTable.route(for: node(), in: RuleEngine(c), now: F.t0) == nil)
    }

    @Test func aChangedLimitEndsTheFlowsOpenedWithTheOldOne() {
        let old = RoutingTable.route(for: node(), in: routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)]))!
        #expect(!RoutingTable.shouldEnd(node(), relayedWith: old, in: routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)])))
        #expect(RoutingTable.shouldEnd(node(), relayedWith: old, in: routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 2_000)])))
        #expect(RoutingTable.shouldEnd(node(), relayedWith: old, in: routing([])))
    }

    @Test func aSpeedLimitRidesAlongWithARoute() {
        var rule = F.rule(.allow, app: .app(nodeRef))
        rule.routeVia = .interface(name: "en0")
        let engine = routing([SpeedLimit(app: nodeRef, downBytesPerSecond: 1_000)], rules: [rule])
        let decision = RoutingTable.route(for: node(), in: engine)
        guard case .relay(let spec) = RoutingTable.plan(decision, transport: .tcp, availableInterfaces: ["en0"], relaysOpen: 0) else {
            Issue.record("relayed"); return
        }
        #expect(spec.target == .interface(name: "en0") && spec.speedLimit?.downBytesPerSecond == 1_000)
        guard case .relay(let fallback) = RoutingTable.plan(decision, transport: .tcp, availableInterfaces: [], relaysOpen: 0) else {
            Issue.record("relayed directly"); return
        }
        #expect(fallback.target == nil && fallback.speedLimit != nil)
        #expect(spec.directRetry?.speedLimit == spec.speedLimit)
    }
}


@Suite("DNS lookup flows in the filter") struct DNSLookupFlowTests {
    typealias F = Fx

    private static let resolver = AppIdentity(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder",
                                              signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.mDNSResponder"))
    private static let server = "10.255.255.1"
    private static let name = "stats.doubleclick.net"

    private static func proxy() -> DNSProxyEngine {
        let engine = DNSProxyEngine()
        engine.update(DNSProxySettings(blockedSuffixes: ["doubleclick.net"]))
        return engine
    }

    @Test func onlyMacOSsOwnResolverIsTheSystemResolver() {
        #expect(DNSLookupFlow.isSystemResolver(Self.resolver))
        var copy = Self.resolver
        copy.path = "/tmp/mDNSResponder"
        #expect(!DNSLookupFlow.isSystemResolver(copy))
        copy = Self.resolver
        copy.signing = CodeSigning(kind: .adHoc, identifier: "com.apple.mDNSResponder")
        #expect(!DNSLookupFlow.isSystemResolver(copy))
        copy.path = ""
        #expect(!DNSLookupFlow.isSystemResolver(copy), "a process that could not be read")
    }

    private static func lookup(_ host: String?, app: AppIdentity = resolver) -> ConnectionRequest {
        F.req(app, host: host, ip: server, port: 53, transport: .udp)
    }

    private static func judged(proxyRunning: Bool, udp: Bool = true, port: UInt16 = 53) -> String? {
        let proxy = proxy()
        return DNSLookupFlow.judgedName(name, isLookup: DNSLookupFlow.isLookup(udp: udp, port: port, direction: .outgoing),
                                        proxyAnswers: { proxyRunning && proxy.answersLocally($0) })
    }

    @Test func aLookupOfANameTheProxyRefusesIsNotDeniedByThatName() {
        let engine = F.engine([], blocklists: [F.blocklist(["*.doubleclick.net"], name: "Known Trackers")], mode: .silentAllow)
        let host = Self.judged(proxyRunning: true)
        #expect(host == nil)
        #expect(engine.evaluate(Self.lookup(host)).action == .allow)
        #expect(engine.evaluate(F.req(F.safari, host: Self.name, ip: "192.0.2.10")).action == .deny)
    }

    @Test func aRuleOnTheProgramOrPortStillDeniesTheLookup() {
        let list = F.blocklist(["*.doubleclick.net"])
        let byApp = F.rule(.deny, app: .app(AppRef(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder", identifyBy: .path)))
        let byPort = F.rule(.deny, port: .single(53))
        let host = Self.judged(proxyRunning: true)
        #expect(F.engine([byApp], blocklists: [list], mode: .silentAllow).evaluate(Self.lookup(host)).action == .deny)
        #expect(F.engine([byPort], blocklists: [list], mode: .silentAllow).evaluate(Self.lookup(host)).action == .deny)
    }

    @Test func withoutTheProxyAnsweringTheNameStillDecides() {
        let engine = F.engine([], blocklists: [F.blocklist(["*.doubleclick.net"])], mode: .silentAllow)
        let host = Self.judged(proxyRunning: false)
        #expect(host == Self.name)
        let verdict = engine.evaluate(Self.lookup(host))
        #expect(verdict.action == .deny)
        #expect(verdict.matchedBlocklistID != nil)
    }

    @Test func onlyLookupsOfNamesTheProxyAnswersLoseTheName() {
        let proxy = Self.proxy()
        #expect(Self.judged(proxyRunning: true, udp: false) == Self.name)
        #expect(Self.judged(proxyRunning: true, port: 443) == Self.name)
        #expect(!DNSLookupFlow.isLookup(udp: true, port: 53, direction: .incoming))
        #expect(DNSLookupFlow.judgedName("www.apple.com", isLookup: true, proxyAnswers: proxy.answersLocally) == "www.apple.com")
        #expect(DNSLookupFlow.judgedName(nil, isLookup: true, proxyAnswers: proxy.answersLocally) == nil)
    }

    @Test func theProxyAnswersBlockedAndOverriddenNamesItself() {
        let engine = DNSProxyEngine()
        engine.update(DNSProxySettings(blockedSuffixes: ["doubleclick.net"], overrides: ["192.0.2.7 printer.example"],
                                       listGroups: [DNSListGroup(list: "Watch", answer: .reportOnly, suffixes: ["watched.example"])]))
        #expect(engine.answersLocally("doubleclick.net"))
        #expect(engine.answersLocally("ad.DoubleClick.net."))
        #expect(engine.answersLocally("printer.example"))
        #expect(!engine.answersLocally("watched.example"))
        #expect(!engine.answersLocally("example.org"))
    }
}

@Suite("Managed settings over the user's") struct ManagedPrecedenceTests {
    typealias F = Fx

    static func engine(_ rules: [Rule], managed: ManagedSettings?, order: [UUID]? = nil, profile: Profile? = nil,
                       mode: OperatingMode = .alert) -> RuleEngine {
        let configuration = FilterConfiguration(rules: rules, groups: [F.group], profile: profile, mode: mode, order: order)
        return RuleEngine(ManagedSettings.applying(managed, to: configuration))
    }

    static let denySlack = ManagedSettings(rules: [.init(action: .deny, server: .domain("slack.com"))])

    @Test func aManagedRuleBeatsAMoreSpecificPriorityRule() {
        var allow = F.rule(.allow, app: .app(AppRef(name: "Slack", bundleID: F.slack.bundleID, teamID: "BQR82RBBHL")), server: .host("wss-primary.slack.com"), port: .single(443))
        allow.isPriority = true
        let verdict = Self.engine([allow], managed: Self.denySlack).evaluate(F.req())
        #expect(verdict.action == .deny)
        #expect(Self.engine([allow], managed: nil).evaluate(F.req()).matchedRuleID == allow.id)
    }

    @Test func aManagedRuleWinsReadTopToBottomThoughTheOrderLeavesItOut() {
        let allow = F.rule(.allow)
        let verdict = Self.engine([allow], managed: Self.denySlack, order: [allow.id]).evaluate(F.req())
        #expect(verdict.action == .deny && verdict.matchedRuleID != allow.id)
    }

    @Test func aManagedRuleAppliesWhicheverProfileIsActive() {
        let none = Profile(name: "Away", enabledGroupIDs: [])
        #expect(Self.engine([], managed: Self.denySlack, profile: none).evaluate(F.req()).action == .deny)
    }

    @Test func aBundleIdentifierMatchesWithItsTeam() {
        let slack = ManagedSettings(rules: [.init(action: .deny, app: "com.tinyspeck.slackmacgap", team: "BQR82RBBHL")])
        #expect(Self.engine([], managed: slack, mode: .silentAllow).evaluate(F.req()).action == .deny)
        let claimed = ManagedSettings(rules: [.init(action: .deny, app: "com.tinyspeck.slackmacgap")])
        #expect(Self.engine([], managed: claimed, mode: .silentAllow).evaluate(F.req()).action == .allow)
    }

    @Test func betweenManagedRulesTheUsualPrecedenceDecides() {
        let managed = ManagedSettings(rules: [.init(action: .deny), .init(action: .allow, server: .host("wss-primary.slack.com"))])
        #expect(Self.engine([], managed: managed).evaluate(F.req()).action == .allow)
        #expect(Self.engine([], managed: managed).evaluate(F.req(host: "other.example")).action == .deny)
    }

    @Test func theManagedModeReplacesTheUsersAndTheFilterCannotBeTurnedOffPausedOrOnlyWatched() {
        var configuration = FilterConfiguration(rules: [], groups: [F.group], mode: .silentAllow)
        (configuration.filterEnabled, configuration.monitorOnly) = (false, true)
        configuration.pause = FilterPause(until: F.t0.addingTimeInterval(3600), bootTime: F.t0)
        let managed = ManagedSettings(mode: .silentDeny)
        let applied = ManagedSettings.applying(managed, to: configuration)
        #expect(applied.mode == .silentDeny && applied.filterEnabled && !applied.monitorOnly && applied.pause == nil)
        #expect(RuleEngine(applied).evaluate(F.req(), now: F.t0).action == .deny)
        let quiet = ManagedSettings.applying(ManagedSettings(locksSettings: true), to: configuration)
        #expect(!quiet.filterEnabled && quiet.monitorOnly && quiet.mode == .silentAllow)
    }

    @Test func onlyTheFilterMakesManagedRules() {
        var claimed = F.rule(.allow, group: ManagedSettings.group)
        claimed.isManaged = true
        var mine = F.rule(.allow)
        mine.isManaged = true
        let applied = ManagedSettings.applying(nil, to: FilterConfiguration(rules: [claimed, mine], groups: [F.group, ManagedSettings.group]))
        #expect(applied.rules.map(\.id) == [mine.id] && applied.rules.allSatisfy { !$0.isManaged })
        #expect(!applied.groups.contains { $0.id == ManagedSettings.groupID })
        let decoded = FilterIPC.decode(Rule.self, from: FilterIPC.encode(mine)!)
        #expect(decoded?.isManaged == false)
    }

    @Test func aUserRuleCannotTakeTheIdOfAManagedOne() throws {
        let managedID = try #require(Self.denySlack.engineRules.first?.id)
        var copy = F.rule(.allow)
        copy.id = managedID
        let applied = ManagedSettings.applying(Self.denySlack, to: FilterConfiguration(rules: [copy], groups: [F.group]))
        #expect(applied.rules.filter { $0.id == managedID }.count == 1 && applied.rules.allSatisfy(\.isManaged))
    }

    @Test func removingTheSettingsReleasesEverything() {
        let configuration = FilterConfiguration(rules: [], groups: [F.group], mode: .silentAllow)
        let released = ManagedSettings.applying(nil, to: ManagedSettings.applying(Self.denySlack, to: configuration))
        #expect(released.rules.isEmpty && RuleEngine(released).evaluate(F.req()).action == .allow)
    }

    @Test func managedRuleIDsStayWhileTheRulesDo() {
        let again = ManagedSettings(rules: [.init(action: .deny, server: .domain("slack.com"))])
        #expect(again.engineRules.map(\.id) == Self.denySlack.engineRules.map(\.id))
        let other = ManagedSettings(rules: [.init(action: .deny, server: .domain("slack.org"))])
        #expect(other.engineRules.first?.id != Self.denySlack.engineRules.first?.id)
    }
}

@Suite("Managed settings payload") struct ManagedPayloadTests {
    @Test func aPropertyListPayloadIsReadThroughTheLibrary() throws {
        let read = ManagedSettings.check([
            "Mode": "silentDeny", "LockSettings": true, "DisableUninstall": false, "PayloadUUID": "x",
            "Rules": [["action": "deny", "app": "/usr/bin/curl", "address": "10.1.0.0/16", "port": "1-1024", "protocol": "tcp"],
                      ["action": "allow", "app": "com.apple.Safari", "domain": "Apple.com", "direction": "both", "name": "Apple"]],
        ] as [String: Any])
        let settings = try read.get()
        #expect(settings.mode == .silentDeny && settings.locksSettings && !settings.disablesUninstall)
        #expect(settings.rules == [
            .init(action: .deny, app: "/usr/bin/curl", server: .cidr(CIDR("10.1.0.0/16")!), port: .range(1, 1024), transport: .tcp),
            .init(action: .allow, app: "com.apple.Safari", server: .domain("apple.com"), direction: .both, name: "Apple"),
        ])
    }

    @Test func oneInvalidEntryRefusesThePayloadAndSaysWhy() {
        guard case .failure(let refusal) = ManagedSettings.check(["Rules": [["action": "deny"], ["action": "deny", "port": 0]]] as [String: Any]) else {
            Issue.record("accepted"); return
        }
        #expect(refusal.reason.contains("rule 2") && refusal.reason.contains("port"))
        guard case .failure = ManagedSettings.check(["Mode": "silentDeny", "Since": Date()] as [String: Any]) else { Issue.record("accepted"); return }
        guard case .failure = ManagedSettings.check(["Mode": Data()] as [String: Any]) else { Issue.record("accepted"); return }
    }

    @Test func everyKeyIsOptional() throws {
        #expect(try ManagedSettings.check([:]).get() == ManagedSettings())
        #expect(!ManagedSettings().enforces)
    }
}
