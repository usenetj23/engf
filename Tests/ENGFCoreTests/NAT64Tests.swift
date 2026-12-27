import Foundation
import Testing
@testable import ENGFCore

@Suite("NAT64") struct NAT64Tests {
    private static let served = "64:ff9b::808:808", other = "64:ff9b::101:101"
    private static let countries = CountryDatabaseStore(contentsOf: GeoIPTests.countryDB)

    private func request(_ ip: String, host: String? = nil) -> ConnectionRequest {
        Fx.req(host: host, ip: ip)
    }

    private func isBlocked(_ ip: String, by condition: RuleCondition) -> Bool {
        let engine = Fx.engine([Rule(action: .deny, condition: condition, groupID: Fx.group.id)], mode: .silentAllow, countryLookup: { Self.countries.countryCode(ip: $0) })
        return engine.evaluate(request(ip), now: Fx.t0).action == .deny
    }

    @Test func onlyThePublicServerIsRead() {
        #expect(IPAddress(Self.served)?.behindNAT64 == IPAddress("8.8.8.8"))
        for text in ["8.8.8.8", "64:ff9b:1::808:808", "64:ff9b::1:808:808", "2001:db8::808:808", "64:ff9b::a00:1", "64:ff9b::c0a8:101", "64:ff9b::7f00:1",
                     "64:ff9b::6440:1", "64:ff9b::a9fe:1", "64:ff9b::", "64:ff9b::e000:fb", "64:ff9b::ffff:ffff", "64:ff9b::f000:1"] {
            #expect(IPAddress(text)?.behindNAT64 == nil, "\(text)")
        }
    }

    @Test func addressRulesHoldForTheServer() {
        for range in ["8.8.8.8", "8.8.8.0/24", "0.0.0.0/0", "64:ff9b::/96", "::/0"] {
            #expect(isBlocked(Self.served, by: RuleCondition(server: .cidr(CIDR(range)!))), "\(range)")
        }
        #expect(!isBlocked(Self.other, by: RuleCondition(server: .cidr(CIDR("8.8.8.0/24")!))))
    }

    @Test func countryRulesHoldForTheServer() {
        #expect(isBlocked(Self.served, by: RuleCondition(geo: .countries(["US"]))))
        #expect(!isBlocked(Self.served, by: RuleCondition(geo: .except(["US"]))))
        #expect(isBlocked(Self.served, by: RuleCondition(geo: .except(["PL"]))))
    }

    @Test func itNeverPassesForTheLocalNetwork() {
        for ip in ["64:ff9b::c0a8:101", "64:ff9b::7f00:1"] {
            #expect(!isBlocked(ip, by: RuleCondition(server: .network(.localNetwork))))
            #expect(!isBlocked(ip, by: RuleCondition(server: .cidr(CIDR("192.168.0.0/16")!))))
            #expect(!request(ip).isFromLocalNetwork)
        }
    }

    @Test func aListNamesTheServerUnlessManySitesShareIt() {
        let list = Fx.blocklist(["8.8.8.8", "185.199.108.0/22"])
        let engine = Fx.engine([], blocklists: [list], mode: .silentAllow)
        let action = { (ip: String, host: String?) in engine.evaluate(request(ip, host: host), now: Fx.t0).action }
        #expect(action(Self.served, nil) == .deny && action(Self.other, nil) == .allow)
        #expect(action("64:ff9b::b9c7:6c99", nil) == .deny && action("64:ff9b::b9c7:6c99", "site.example") == .allow)
    }

    @Test func aRangeOfNAT64AddressesRanksAsItsServers() {
        let allow = Fx.rule(.allow, server: .cidr(CIDR("64:ff9b::/96")!)), narrow = ServerMatcher.cidr(CIDR("8.8.8.0/24")!)
        let request = Fx.req(host: nil, ip: Self.served)
        #expect(Fx.engine([allow, Fx.rule(.deny, server: narrow)]).evaluate(request, now: Fx.t0).action == .deny)
        #expect(Fx.engine([allow], blocklists: [Fx.blocklist(["8.8.8.0/24"])]).evaluate(request, now: Fx.t0).action == .deny)
        #expect(Fx.engine([Fx.rule(.allow, server: narrow)], blocklists: [Fx.blocklist(["64:ff9b::/96"])]).evaluate(request, now: Fx.t0).action == .allow)
    }

    @Test func anAllowForTheServersHidesARuleForTheirNAT64Addresses() {
        let allow = Fx.rule(.allow, server: .cidr(CIDR("8.8.8.0/24")!)), narrow = CIDR("64:ff9b::808:808")!
        #expect(RuleAnalysis([allow, Fx.rule(.allow, server: .cidr(narrow))]).includes(0, 1))
        #expect(!RuleAnalysis([Fx.rule(.allow, server: .cidr(CIDR("10.0.0.0/8")!)), Fx.rule(.allow, server: .cidr(CIDR("64:ff9b::a00:1")!))]).includes(0, 1))
        for (range, other, isCovered) in [("8.8.8.0/24", "64:ff9b::808:808", true), ("8.8.0.0/16", "64:ff9b::808:0/112", true), ("8.8.8.0/24", "64:ff9b::808:0/112", false),
                                          ("10.0.0.0/8", "64:ff9b::a00:1", false), ("0.0.0.0/0", "64:ff9b::/96", false), ("8.0.0.0/8", "8.8.8.0/24", true)] {
            #expect(CIDR(range)!.includes(CIDR(other)!) == isCovered, "\(range) \(other)")
        }
    }

    @Test func aWellKnownResolverIsNotBlockedByItself() {
        #expect(AttackPatternGuard.isWellKnownService(Self.served) && AttackPatternGuard.isProtected(entity: Self.served))
        #expect(!AttackPatternGuard.isWellKnownService("64:ff9b::cb00:7118"))
    }

    @Test func rangesOfTwoFamiliesMayMeet() {
        let range = { (text: String) in CIDR(text)! }
        #expect(!range("8.8.8.0/24").isApart(from: range("::/0")) && !range("64:ff9b::808:808").isApart(from: range("8.8.8.0/24")))
        #expect(range("8.8.8.0/24").isApart(from: range("2001:db8::/32")) && range("8.8.8.0/24").isApart(from: range("64:ff9b::101:0/112")))
        #expect(range("8.8.8.0/24").isApart(from: range("8.8.9.0/24")) && !range("8.8.8.0/24").isApart(from: range("8.0.0.0/8")))
    }

    @Test func anUnknownCountryIsNone() {
        #expect(MMDBPlace(countryCode: "ZZ").knownCountryCode == nil && MMDBPlace(countryCode: "PL").knownCountryCode == "PL")
    }
}
