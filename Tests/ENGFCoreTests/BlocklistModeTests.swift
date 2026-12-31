import Foundation
import Testing
@testable import ENGFCore

@Suite("DNS room for blocking lists") struct DNSListRoomTests {
    @Test func reportedNamesNeverTakeTheRoomOfBlockedOnes() {
        let many = (0..<DNSFirewallPolicy.maxBlockedSuffixes).map { "n\($0).report.example" }
        let policy = DNSFirewallPolicy(lists: [.init(list: "Trial", action: nil, suffixes: many),
                                               .init(list: "Ads", action: .nxdomain, suffixes: ["ads.example"])])
        #expect(policy.isBlocked("ads.example"))
    }
}

@Suite("Report-only blocklists")
struct BlocklistReportOnlyTests {
    private func reportOnly(_ entries: [String], name: String = "Trial") -> Blocklist {
        var list = Fx.blocklist(entries, name: name)
        list.status = .reportOnly
        return list
    }

    @Test func aReportOnlyListAllowsAndRecordsWhatItWouldHaveBlocked() throws {
        let list = reportOnly(["*.tracker.example"])
        let e = Fx.engine([], blocklists: [list], mode: .silentAllow)
        let v = e.evaluate(Fx.req(host: "ads.tracker.example"))
        #expect(v.action == .allow)
        #expect(v.wouldHave == .deny)
        #expect(v.matchedBlocklistID == list.id)
        #expect(v.reason.hasPrefix("Report only: “Blocked by blocklist “Trial” (matches *.tracker.example)”"))
        #expect(e.evaluate(Fx.req(host: "example.org")).wouldHave == nil, "a name the list does not hold is not reported")
    }

    @Test func theSameListEnforcingDenies() {
        var list = reportOnly(["*.tracker.example"])
        list.status = .on
        let v = Fx.engine([], blocklists: [list], mode: .silentAllow).evaluate(Fx.req(host: "ads.tracker.example"))
        #expect(v.action == .deny)
        #expect(v.wouldHave == nil)
        #expect(v.matchedBlocklistID == list.id)
    }

    @Test func anOffListReportsNothing() {
        var list = reportOnly(["*.tracker.example"])
        list.status = .off
        let v = Fx.engine([], blocklists: [list], mode: .silentAllow).evaluate(Fx.req(host: "ads.tracker.example"))
        #expect(v.action == .allow && v.wouldHave == nil && v.matchedBlocklistID == nil)
    }

    @Test func aUserRuleStillBeatsTheListAsWhenItIsOn() {
        let list = reportOnly(["*.adserver.example"])
        let exception = Fx.rule(.allow, server: .domain("adserver.example"))
        let v = Fx.engine([exception], blocklists: [list], mode: .silentAllow).evaluate(Fx.req(host: "cdn.adserver.example"))
        #expect(v.action == .allow && v.wouldHave == nil)
        #expect(v.matchedRuleID == exception.id)
    }

    @Test func aBroaderAllowIsReportedAsTheListWouldBeatIt() {
        let list = reportOnly(["*.tracker.example"])
        let broad = Fx.rule(.allow, app: .app(Fx.safari.ref()))
        let v = Fx.engine([broad], blocklists: [list], mode: .silentAllow).evaluate(Fx.req(Fx.safari, host: "ads.tracker.example"))
        #expect(v.action == .allow && v.wouldHave == .deny && v.matchedBlocklistID == list.id)
    }

    @Test func aConnectionDeniedAnywayKeepsItsVerdict() {
        let list = reportOnly(["*.tracker.example"])
        let deny = Fx.rule(.deny, app: .app(Fx.slack.ref()))
        let v = Fx.engine([deny], blocklists: [list], mode: .silentAllow).evaluate(Fx.req(host: "ads.tracker.example"))
        #expect(v.action == .deny)
        let silent = Fx.engine([], blocklists: [list], mode: .silentDeny).evaluate(Fx.req(host: "ads.tracker.example"))
        #expect(silent.action == .deny && silent.source == .modeDefault(.silentDeny))
    }

    @Test func anEnforcingListStillBlocksBesideAReportOnlyOne() {
        let on = Fx.blocklist(["*.tracker.example"], name: "Enforced")
        let trial = reportOnly(["*.tracker.example", "*.other.example"])
        let e = Fx.engine([], blocklists: [trial, on], mode: .silentAllow)
        #expect(e.evaluate(Fx.req(host: "ads.tracker.example")).matchedBlocklistID == on.id)
        #expect(e.evaluate(Fx.req(host: "ads.tracker.example")).action == .deny)
        #expect(e.evaluate(Fx.req(host: "x.other.example")).wouldHave == .deny)
    }

    @Test func pauseReportsNothing() {
        let list = reportOnly(["*.tracker.example"])
        var configuration = RuleEngine.Configuration(rules: [], groups: [Fx.group], blocklists: [list], mode: .silentAllow)
        configuration.pause = FilterPause(until: Fx.t0.addingTimeInterval(600))
        let v = RuleEngine(configuration).evaluate(Fx.req(host: "ads.tracker.example"), now: Fx.t0)
        #expect(v.source == .paused && v.wouldHave == nil)
    }

    @Test func monitoringModeKeepsTheReport() {
        let list = reportOnly(["*.tracker.example"])
        let configuration = RuleEngine.Configuration(rules: [], groups: [Fx.group], blocklists: [list], mode: .silentAllow, monitorOnly: true)
        let v = RuleEngine(configuration).evaluate(Fx.req(host: "ads.tracker.example"))
        #expect(v.action == .allow && v.wouldHave == .deny && v.matchedBlocklistID == list.id)
    }

    @Test func aRebuiltEngineReusesAndStillReports() {
        let list = reportOnly(["*.tracker.example"])
        let first = Fx.engine([], blocklists: [list], mode: .silentAllow)
        let second = RuleEngine(first.configuration, reusing: first)
        #expect(second.evaluate(Fx.req(host: "ads.tracker.example")).wouldHave == .deny)
    }

    @Test func theExplanationNamesTheList() {
        let list = reportOnly(["*.tracker.example"])
        let result = ConnectionExplainer.explain(request: Fx.req(host: "ads.tracker.example"),
                                                 engine: Fx.engine([], blocklists: [list], mode: .silentAllow))
        #expect(result.source == .reportOnly)
        #expect(result.listName == "Trial")
        #expect(result.listEntry == "*.tracker.example")
    }
}

@Suite("Blocklist status and DNS answer decoding")
struct BlocklistModeDecodingTests {
    private func decode(_ json: String) throws -> Blocklist {
        try JSONDecoder().decode(Blocklist.self, from: Data(json.utf8))
    }

    private let base = #""id":"5D7E4A3C-0F3B-4C47-9C1A-2B3C4D5E6F70","name":"Old","source":{"imported":{"path":"/tmp/x"}}"#

    @Test func aListSavedBeforeTheFieldsDecodesAsBefore() throws {
        let on = try decode("{\(base),\"isEnabled\":true}")
        #expect(on.status == .on && on.dnsAnswer == nil && !on.reportsOnly)
        let off = try decode("{\(base),\"isEnabled\":false}")
        #expect(off.status == .off)
    }

    @Test func statusAndAnswerSurviveARoundTrip() throws {
        var list = Fx.blocklist(["*.a.example"])
        list.status = .reportOnly
        list.dnsAnswer = .noData
        let back = try JSONDecoder().decode(Blocklist.self, from: JSONEncoder().encode(list))
        #expect(back.status == .reportOnly && back.dnsAnswer == .noData && !back.isEnabled)
    }

    @Test func anAnswerALaterVersionAddedReadsAsTheDefault() throws {
        let list = try decode("{\(base),\"isEnabled\":true,\"dnsAnswer\":\"somethingNew\"}")
        #expect(list.dnsAnswer == nil && list.status == .on)
    }

    @Test func reportOnlyIsIgnoredWhileTheListIsOn() throws {
        let list = try decode("{\(base),\"isEnabled\":true,\"reportsOnly\":true}")
        #expect(list.status == .on && !list.isReportOnly)
    }

    @Test func settingTheStatusKeepsTheFieldsConsistent() {
        var list = Fx.blocklist(["*.a.example"])
        list.status = .reportOnly
        #expect(!list.isEnabled && list.reportsOnly)
        list.status = .on
        #expect(list.isEnabled && !list.reportsOnly)
        list.status = .off
        #expect(!list.isEnabled && !list.reportsOnly)
    }

    @Test func aFilterConfigurationKeepsTheStatusAcrossTheBoundary() throws {
        var list = Fx.blocklist(["*.a.example"])
        list.status = .reportOnly
        let configuration = RuleEngine.Configuration(rules: [], groups: [Fx.group], blocklists: [list])
        let data = try JSONEncoder().encode(configuration)
        let back = try #require(FilterIPC.decode(RuleEngine.Configuration.self, from: data))
        #expect(back.blocklists.first?.status == .reportOnly)
    }
}

@Suite("DNS answer per blocklist")
struct BlocklistDNSAnswerTests {
    private static let sinkhole = "192.0.2.80"

    private func query(_ name: String, type: DNSRecordType = .a) throws -> DNSPacket {
        try DNSPacket(id: 7, flags: 0x0100, questions: [DNSQuestion(name: name, type: type)])
    }

    private func settings(_ groups: [DNSListGroup], blocked: [String] = [], sinkhole: String = sinkhole) -> DNSProxySettings {
        DNSProxySettings(blockedSuffixes: blocked, sinkholeAddress: sinkhole, listGroups: groups)
    }

    private func reply(_ name: String, _ policy: DNSFirewallPolicy) throws -> DNSPacket? {
        let packet = try query(name)
        return try DNSResponseBuilder.response(for: policy.evaluate(packet, activeProfile: "default"), to: packet)
    }

    @Test func eachAnswerGivesItsReply() throws {
        let policy = settings([
            DNSListGroup(list: "A", answer: .nxdomain, suffixes: ["nx.example"]),
            DNSListGroup(list: "B", answer: .noData, suffixes: ["empty.example"]),
            DNSListGroup(list: "C", answer: .sinkhole, suffixes: ["sink.example"]),
            DNSListGroup(list: "D", answer: .reportOnly, suffixes: ["trial.example"]),
        ]).policy
        let nx = try #require(try reply("a.nx.example", policy))
        #expect(nx.responseCode == .notExistent)
        let empty = try #require(try reply("a.empty.example", policy))
        #expect(empty.responseCode == .noError && empty.records.isEmpty)
        let sink = try #require(try reply("a.sink.example", policy))
        #expect(sink.responseCode == .noError && sink.records.first?.data == IPAddress(Self.sinkhole)?.bytes)
        #expect(try reply("a.trial.example", policy) == nil, "report only forwards the lookup")
        #expect(policy.reported("a.trial.example", activeProfile: "default")?.list == "D")
        #expect(policy.reported("a.trial.example", activeProfile: "default")?.suffix == "trial.example")
    }

    @Test func withoutGroupsEveryNameGetsTheOneAnswerAsBefore() throws {
        let policy = DNSProxySettings(blockedSuffixes: ["ads.example"], sinkholeAddress: Self.sinkhole).policy
        let sink = try #require(try reply("x.ads.example", policy))
        #expect(sink.records.first?.data == IPAddress(Self.sinkhole)?.bytes)
        let nx = try #require(try reply("x.ads.example", DNSProxySettings(blockedSuffixes: ["ads.example"]).policy))
        #expect(nx.responseCode == .notExistent)
    }

    @Test func theSinkholeAnswerWithoutAnAddressSaysTheNameDoesNotExist() throws {
        let policy = settings([DNSListGroup(list: "C", answer: .sinkhole, suffixes: ["sink.example"])], sinkhole: "").policy
        #expect(try reply("a.sink.example", policy)?.responseCode == .notExistent)
    }

    @Test func aReportedNameNeverWeakensABlock() throws {
        let policy = settings([
            DNSListGroup(list: "Trial", answer: .reportOnly, suffixes: ["ads.example", "a.ads.example"]),
            DNSListGroup(list: "Enforced", answer: .noData, suffixes: ["ads.example"]),
        ], blocked: ["tracker.example"]).policy
        #expect(try reply("a.ads.example", policy)?.responseCode == .noError)
        #expect(policy.isBlocked("a.ads.example"))
        #expect(policy.reported("a.ads.example", activeProfile: "default") == nil)
        let reportedBlocked = settings([DNSListGroup(list: "Trial", answer: .reportOnly, suffixes: ["tracker.example"])], blocked: ["tracker.example"]).policy
        #expect(reportedBlocked.reported("x.tracker.example", activeProfile: "default") == nil)
        #expect(reportedBlocked.isBlocked("x.tracker.example"))
    }

    @Test func theDefaultListKeepsItsAnswerAndTheFirstListWins() throws {
        let policy = settings([
            DNSListGroup(list: "A", answer: .noData, suffixes: ["ads.example", "shared.example"]),
            DNSListGroup(list: "B", answer: .nxdomain, suffixes: ["shared.example"]),
        ], blocked: ["ads.example"]).policy
        #expect(try reply("ads.example", policy)?.records.first?.data == IPAddress(Self.sinkhole)?.bytes, "the user's own names keep the global answer")
        #expect(try reply("shared.example", policy)?.responseCode == .noError)
    }

    @Test func settingsSavedBeforeListGroupsDecode() throws {
        let old = #"{"blockedSuffixes":["ads.example"],"overrides":[],"sinkholeAddress":"","upstream":""}"#
        let settings = try #require(DNSProxySettings(data: Data(old.utf8)))
        #expect(settings.listGroups == nil)
        #expect(settings.policy.isBlocked("ads.example"))
        let encoded = try #require(self.settings([DNSListGroup(list: "A", answer: .noData, suffixes: ["a.example"])]).encoded())
        let roundTrip = try #require(DNSProxySettings(data: encoded))
        #expect(roundTrip.listGroups?.first?.answer == .noData)
    }

    @Test func invalidSuffixesAndLongNamesAreBounded() {
        let long = String(repeating: "n", count: 500)
        let policy = settings([DNSListGroup(list: long, answer: .reportOnly, suffixes: ["single", "ok.example"])]).policy
        #expect(policy.reported("single", activeProfile: "default") == nil, "a single label is refused as for blocked names")
        #expect(policy.reported("ok.example", activeProfile: "default")?.list.count == DNSListGroup.maximumNameLength)
    }

    @Test func theDNSLogMarksAnAnsweredNameAReportOnlyListHolds() {
        let log = DNSQueryLog()
        let event = ResolvedQuery(id: 1, name: "a.trial.example", qtype: .a, decision: .forward,
                                  outcome: .forwarded(upstream: DNSUpstream(.plain(host: "192.0.2.1", port: 53))!))
        log.record(event, application: nil, milliseconds: 3, wouldBlock: "Trial (trial.example)")
        log.record(ResolvedQuery(name: "b.example", outcome: .answeredBlocked(matched: "b.example")), application: nil, milliseconds: 0, wouldBlock: "Trial")
        let entries = log.snapshot().entries
        #expect(entries.first?.wouldBlock == "Trial (trial.example)")
        #expect(entries.last?.wouldBlock == nil, "a blocked answer is not a report")
    }
}

@Suite("Connection to a sinkholed name")
struct SinkholedNameTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let sinkhole = IPAddress("192.0.2.80")

    private func connection(_ app: String, host: String?, ip: String) -> Connection {
        Connection(app: AppIdentity(name: app, path: "/tmp/\(app)", signing: CodeSigning(kind: .unsigned)),
                   endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp),
                   bytesSent: 10, bytesReceived: 0, connectionCount: 1, firstSeen: now, lastSeen: now,
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private var policy: DNSFirewallPolicy {
        DNSProxySettings(blockedSuffixes: ["c2.example"], sinkholeAddress: "192.0.2.80",
                         listGroups: [DNSListGroup(list: "Quiet", answer: .noData, suffixes: ["quiet.example"])]).policy
    }

    private func findings(_ connections: [Connection], sinkhole: IPAddress?, policy: @escaping () -> DNSFirewallPolicy) -> [SecurityAlert] {
        var watch = ProgramWatch()
        watch.sinkhole = sinkhole
        watch.dnsPolicy = policy
        return watch.findings(in: connections, now: now).sinkholedNames
    }

    @Test func aProgramConnectingToTheSinkholeUnderASinkholedNameIsNamed() throws {
        let found = findings([
            connection("dropper", host: "beacon.c2.example", ip: "192.0.2.80"),
            connection("helper", host: "beacon.c2.example", ip: "192.0.2.80"),
        ], sinkhole: sinkhole, policy: { policy })
        let alert = try #require(found.first)
        #expect(found.count == 1)
        #expect(alert.kind == .sinkholedName && alert.entity == "beacon.c2.example")
        #expect(alert.appNames == ["dropper", "helper"])
    }

    @Test func nothingWithoutANameAnotherAddressOrAnotherAnswer() {
        let found = findings([
            connection("raw", host: nil, ip: "192.0.2.80"),
            connection("browser", host: "admin.lan.example", ip: "192.0.2.80"),
            connection("app", host: "beacon.c2.example", ip: "203.0.113.5"),
            connection("app", host: "x.quiet.example", ip: "192.0.2.80"),
        ], sinkhole: sinkhole, policy: { policy })
        #expect(found.isEmpty)
        #expect(findings([connection("a", host: "beacon.c2.example", ip: "192.0.2.80")],
                         sinkhole: nil, policy: { policy }).isEmpty)
    }

    @Test func thePolicyIsReadOnlyWhenAConnectionWentToTheSinkhole() {
        var read = false
        _ = findings([connection("a", host: "x.example", ip: "203.0.113.5")], sinkhole: sinkhole,
                     policy: { read = true; return policy })
        #expect(!read)
    }
}
