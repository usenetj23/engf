import Foundation
import Testing
@testable import ENGFCore

@Suite("Exit country") struct ExitCountryTests {

    private func reply(id: UInt16, name: String = ExitAddress.dnsName, addresses: [[UInt8]]) -> Data {
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x81, 0x80, 0, 1, 0, UInt8(addresses.count), 0, 0, 0, 0]
        for label in name.split(separator: ".") { bytes.append(UInt8(label.utf8.count)); bytes.append(contentsOf: label.utf8) }
        bytes.append(contentsOf: [0, 0, 1, 0, 1])
        for address in addresses {
            bytes.append(contentsOf: [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + address)
        }
        return Data(bytes)
    }

    @Test func readsTheAddressFromADNSReply() {
        #expect(ExitAddress.fromDNSReply(reply(id: 7, addresses: [[8, 8, 4, 4]]), id: 7) == "8.8.4.4")
        #expect(ExitAddress.fromDNSReply(reply(id: 7, addresses: [[8, 8, 4, 4]]), id: 8) == nil)
        #expect(ExitAddress.fromDNSReply(reply(id: 7, name: "example.com", addresses: [[8, 8, 4, 4]]), id: 7) == nil)
        #expect(ExitAddress.fromDNSReply(reply(id: 7, addresses: [[192, 168, 1, 5]]), id: 7) == nil)
        #expect(ExitAddress.fromDNSReply(reply(id: 7, addresses: [[10, 0, 0, 1], [8, 8, 4, 4]]), id: 7) == "8.8.4.4")
        #expect(ExitAddress.fromDNSReply(Data([1, 2, 3]), id: 7) == nil)
    }

    @Test func readsTheAddressFromAnHTTPSBody() {
        #expect(ExitAddress.fromBody(Data("8.8.8.8\n".utf8)) == "8.8.8.8")
        #expect(ExitAddress.fromBody(Data("fl=1\nip=1.1.1.1\nts=1\n".utf8)) == "1.1.1.1")
        #expect(ExitAddress.fromBody(Data("<html>8.8.8.8</html>".utf8)) == nil)
        #expect(ExitAddress.fromBody(Data("192.168.0.2".utf8)) == nil)
        #expect(ExitAddress.fromBody(Data()) == nil)
        #expect(ExitAddress.fromBody(Data(repeating: 0x31, count: ExitAddress.maximumBodyBytes + 1)) == nil)
    }

    @Test func onlyAnHTTPSAddressWithoutCredentialsIsUsable() {
        #expect(ExitAddress.validURL("https://example.com/ip") != nil)
        #expect(ExitAddress.validURL("http://example.com/ip") == nil)
        #expect(ExitAddress.validURL("https://user:secret@example.com/") == nil)
        #expect(ExitAddress.validURL("https://") == nil)
        #expect(ExitAddress.validURL("not a url") == nil)
    }


    @Test func mapsTheExitAddressToACountryWithTheBundledDatabase() async throws {
        let store = CountryDatabaseStore(contentsOf: GeoIPTests.countryDB)
        let lookup = ExitLookup { _, _, _ in "8.8.8.8" }
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let reading = try await lookup.read(source: .openDNS, url: "", interface: nil, now: now, country: { store.countryCode(ip: $0) })
        #expect(reading.address == "8.8.8.8" && reading.country == "US" && reading.at == now)
    }

    @Test func aMissingDatabaseLeavesTheCountryUnknownButKeepsTheAddress() async throws {
        let lookup = ExitLookup { _, _, _ in "8.8.8.8" }
        let reading = try await lookup.read(source: .openDNS, url: "", interface: nil, now: Date(), country: { _ in nil })
        #expect(reading.country == nil)
    }

    @Test func aPrivateAnswerFailsTheLookup() async {
        let lookup = ExitLookup { _, _, _ in "10.1.2.3" }
        await #expect(throws: ExitLookup.Failure.notAnAddress) {
            try await lookup.read(source: .https, url: "https://example.com", interface: nil, now: Date(), country: { _ in "US" })
        }
    }


    private let group = RuleGroup(name: "g")
    private let app = AppIdentity(name: "client", path: "/opt/client", signing: .adHoc)
    private var ref: AppRef { AppRef(name: "client", path: "/opt/client", identifyBy: .path) }

    private func rule(_ exit: ExitCountryRule?, action: RuleAction = .allow, interface: InterfaceMatcher = .any) -> Rule {
        var rule = Rule(action: action, condition: RuleCondition(app: .app(ref), interface: interface), groupID: group.id)
        rule.exitCountry = exit
        return rule
    }

    private func verdict(_ rules: [Rule], exit: [String: String] = [:], ip: String = "203.0.113.1", over: NetworkInterface = .ethernet,
                         onSubnet: Bool = false) -> Verdict {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [group], mode: .silentAllow)
        configuration.exitCountries = exit
        return RuleEngine(configuration).evaluate(ConnectionRequest(app: app, host: nil, ip: ip, port: 443, interface: over, onLocalSubnet: onSubnet))
    }

    private let swissOnly = ExitCountryRule(countries: ["ch"], whenUnknown: .block)

    @Test func insideTheChosenCountryTheRuleDecidesAsUsual() {
        let v = verdict([rule(swissOnly)], exit: ["": "CH"])
        #expect(v.action == .allow)
    }

    @Test func outsideTheChosenCountryTheConnectionIsDenied() {
        let guarded = rule(swissOnly)
        var narrow = rule(nil)
        narrow.condition.server = .cidr(CIDR("203.0.113.1")!)
        let v = verdict([guarded, narrow], exit: ["": "DE"])
        #expect(v.action == .deny && v.source == .rule(guarded.id))
        #expect(v.reason.contains("Germany"))
    }

    @Test func anUnknownExitFollowsTheRulesChoice() {
        let blocking = rule(ExitCountryRule(countries: ["CH"], whenUnknown: .block))
        let allowing = rule(ExitCountryRule(countries: ["CH"], whenUnknown: .allow))
        #expect(verdict([blocking]).action == .deny)
        #expect(verdict([blocking]).reason.contains("not known"))
        #expect(verdict([allowing]).action == .allow)
        #expect(verdict([blocking], exit: ["": ""]).action == .deny)
        #expect(verdict([allowing], exit: ["": ""]).action == .allow)
    }

    @Test func theLocalNetworkAndLoopbackAreNeverStopped() {
        let guarded = rule(swissOnly)
        #expect(verdict([guarded], exit: ["": "DE"], ip: "192.168.1.5", onSubnet: true).action == .allow)
        #expect(verdict([guarded], exit: ["": "DE"], ip: "127.0.0.1", over: .loopback).action == .allow)
    }

    @Test func aReadingForTheConnectionsInterfaceBeatsTheDefaultRoute() {
        let tunnel = NetworkInterface(name: "utun4", kind: .vpn)
        let guarded = rule(swissOnly)
        #expect(verdict([guarded], exit: ["": "DE", "utun4": "CH"], over: tunnel).action == .allow)
        #expect(verdict([guarded], exit: ["": "CH", "utun4": "DE"], over: tunnel).action == .deny)
        #expect(verdict([guarded], exit: ["": "CH", "utun4": ""], over: tunnel).action == .deny)
        #expect(verdict([guarded], exit: ["": "CH"], over: tunnel).action == .allow)
    }

    @Test func otherAppsAndDisabledRulesAreNotAffected() {
        var disabled = rule(swissOnly)
        disabled.isEnabled = false
        #expect(verdict([disabled], exit: ["": "DE"]).action == .allow)
        let other = AppRef(name: "other", path: "/opt/other", identifyBy: .path)
        var elsewhere = Rule(action: .allow, condition: RuleCondition(app: .app(other)), groupID: group.id)
        elsewhere.exitCountry = swissOnly
        #expect(verdict([elsewhere], exit: ["": "DE"]).action == .allow)
        #expect(verdict([rule(nil)], exit: ["": "DE"]).action == .allow)
    }

    @Test func theConditionSurvivesSavingAndOldRulesHaveNone() throws {
        let saved = rule(ExitCountryRule(countries: ["ch", "de", "CH"], whenUnknown: .allow))
        #expect(saved.exitCountry?.countries == ["CH", "DE"])
        let back = try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(saved))
        #expect(back.exitCountry == saved.exitCountry)
        #expect(try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(rule(nil))).exitCountry == nil)
        var configuration = RuleEngine.Configuration()
        configuration.exitCountries = ["": "CH"]
        configuration.exitReadAt = Date(timeIntervalSince1970: 1_800_000_000)
        let read = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(configuration))
        #expect(read.exitCountries == ["": "CH"] && read.exitReadAt == configuration.exitReadAt)
    }

    @Test func aChangeOfTheExitCountryChangesTheConfigurationFingerprint() {
        var a = RuleEngine.Configuration(rules: [rule(swissOnly)], groups: [group])
        let before = a.fingerprint
        a.exitCountries = ["": "CH"]
        #expect(a.fingerprint != before)
    }


    @Test func theFilterTrustsOnlyAReadingTheAppSentAfterItsNetworkChanged() {
        let read = Date(timeIntervalSince1970: 1_800_000_000)
        func trusts(_ readAt: Date?, networkChangedAt: Date?, _ source: InForce.Source = .app) -> Bool {
            var state = InForce()
            if let networkChangedAt { state.networkChanged(at: networkChangedAt) }
            return state.way(for: source, exitReadAt: readAt).trustsExit
        }
        #expect(!trusts(nil, networkChangedAt: nil) && trusts(read, networkChangedAt: nil))
        #expect(trusts(read, networkChangedAt: read.addingTimeInterval(-1)))
        #expect(!trusts(read, networkChangedAt: read) && !trusts(read, networkChangedAt: read.addingTimeInterval(1)))
        #expect(!trusts(read, networkChangedAt: nil, .again) && !trusts(read, networkChangedAt: nil, .saved))
    }

    @Test func anUntrustedReadingReachesTheEngineAsUnknown() throws {
        var c = RuleEngine.Configuration(rules: [rule(swissOnly)], groups: [group], mode: .silentAllow)
        c.exitCountries = ["": "CH"]
        let request = ConnectionRequest(app: app, host: nil, ip: "203.0.113.1", port: 443, interface: .ethernet)
        func outcome(trusting: Bool) throws -> RuleAction {
            let prepared = try ConfigurationGate.prepare(c, trustingVPN: false, activeKinds: nil, trustingExit: trusting, replacing: nil,
                                                         inspectionInForce: InspectionSettings()).get()
            return prepared.engine.evaluate(request).action
        }
        #expect(try outcome(trusting: true) == .allow)
        #expect(try outcome(trusting: false) == .deny)
    }


    private func due(_ planner: inout ExitRefreshPlanner, now: Date, networkKey: String, isUsed: Bool) -> Bool {
        planner.isDue(now: now, networkKey: networkKey, isUsed: isUsed)
    }

    @Test func theLookupIsDueOnFirstUseOnANetworkChangeAndEveryInterval() {
        var planner = ExitRefreshPlanner()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let wifi = ExitRefreshPlanner.networkKey(isSatisfied: true, interfaceNames: ["en0"])
        let withVPN = ExitRefreshPlanner.networkKey(isSatisfied: true, interfaceNames: ["utun4", "en0"])
        #expect(due(&planner, now: start, networkKey: wifi, isUsed: true))
        planner.finished(succeeded: true)
        #expect(!due(&planner, now: start.addingTimeInterval(30), networkKey: wifi, isUsed: true))
        #expect(due(&planner, now: start.addingTimeInterval(31), networkKey: withVPN, isUsed: true))
        #expect(due(&planner, now: start.addingTimeInterval(32), networkKey: wifi, isUsed: true))
        #expect(!due(&planner, now: start.addingTimeInterval(32 + ExitRefreshPlanner.interval - 1), networkKey: wifi, isUsed: true))
        #expect(due(&planner, now: start.addingTimeInterval(32 + ExitRefreshPlanner.interval), networkKey: wifi, isUsed: true))
        #expect(withVPN == ExitRefreshPlanner.networkKey(isSatisfied: true, interfaceNames: ["en0", "utun4"]))
    }

    @Test func aFailedLookupIsRetriedSooner() {
        var planner = ExitRefreshPlanner()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(due(&planner, now: start, networkKey: "k", isUsed: true))
        planner.finished(succeeded: false)
        #expect(!due(&planner, now: start.addingTimeInterval(ExitRefreshPlanner.retryAfterFailure - 1), networkKey: "k", isUsed: true))
        #expect(due(&planner, now: start.addingTimeInterval(ExitRefreshPlanner.retryAfterFailure), networkKey: "k", isUsed: true))
    }

    @Test func nothingIsDueWhileNoRuleUsesIt() {
        var planner = ExitRefreshPlanner()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(!due(&planner, now: start, networkKey: "k", isUsed: false))
        #expect(!due(&planner, now: start.addingTimeInterval(86_400), networkKey: "other", isUsed: false))
        #expect(due(&planner, now: start.addingTimeInterval(86_401), networkKey: "k", isUsed: true))
    }

    @Test func theLookupDefaultsToOpenDNSAndRulesDefaultToBlocking() throws {
        let settings = AppSettings()
        #expect(settings.exitLookupSource == .openDNS && settings.exitLookupURL.isEmpty)
        let read = try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8))
        #expect(read.exitLookupSource == .openDNS)
        #expect(ExitCountryRule(countries: ["CH"]).whenUnknown == .block)
        #expect(RuleEngine.Configuration().exitCountries.isEmpty)
    }
}
