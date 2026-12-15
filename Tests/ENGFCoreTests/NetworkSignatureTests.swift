import Foundation
import Testing
@testable import ENGFCore

@Suite("Network signatures") struct NetworkSignatureTests {
    static func sig(_ subnet: String, _ mac: String) -> NetworkSignature {
        NetworkSignature(subnet: CIDR(subnet)!, gatewayMAC: mac)!
    }
    static let homeWiFi = sig("192.168.1.0/24", "3c:84:6a:1:2:3")
    static let homeCable = sig("192.168.1.0/24", "3c:84:6a:1:2:4")
    static let cafe = sig("192.168.1.0/24", "aa:bb:cc:dd:ee:ff")
    static let office = sig("10.22.200.0/24", "00:11:22:33:44:55")

    static let home = Profile(name: "Home", wifiNetworks: ["Home"], sortOrder: 0)
    static let work = Profile(name: "Work", activatesOnEthernet: true, sortOrder: 1)
    static let fallback = Profile(name: "Public", isFallback: true, sortOrder: 2)
    static let profiles = [home, work, fallback]
    static let bound: [UUID: Set<NetworkSignature>] = [home.id: [homeWiFi, homeCable], work.id: [office]]

    func pick(_ network: NetworkContext) -> String? {
        ProfileSwitcher.select(from: Self.profiles, for: network, networks: Self.bound)?.name
    }

    @Test func theMACIsStoredInCanonicalForm() {
        #expect(Self.sig("192.168.1.0/24", "3c:84:6a:1:2:3") == Self.sig("192.168.1.0/24", "3C-84-6A-01-02-03"))
        #expect(Self.homeWiFi.gatewayMAC == "3C:84:6A:01:02:03")
    }

    @Test func onlyAnIPv4SubnetAndARealMACAreAccepted() {
        #expect(NetworkSignature(subnet: CIDR("2405:4802:33:b330::/64")!, gatewayMAC: "3c:84:6a:01:02:03") == nil)
        #expect(NetworkSignature(subnet: CIDR("192.168.1.0/24")!, gatewayMAC: "not a mac") == nil)
    }

    @Test func cableAndWiFiTogetherMatchTheBoundProfile() {
        #expect(pick(NetworkContext(signatures: [Self.homeWiFi, Self.homeCable])) == "Home")
        #expect(pick(NetworkContext(signatures: [Self.homeWiFi])) == "Home")
    }

    @Test func oneUnknownNetworkAmongKnownOnesDoesNotMatch() {
        #expect(pick(NetworkContext(signatures: [Self.homeWiFi, Self.cafe])) == "Public")
        #expect(pick(NetworkContext(signatures: [Self.homeWiFi, Self.office, Self.cafe])) == "Public")
    }

    @Test func theFallbacksOwnConditionsComeAfterTheOtherProfiles() {
        var fallback = Self.fallback
        fallback.autoSwitch = true
        fallback.activatesOnEthernet = true
        var home = Profile(name: "Home", activatesOnEthernet: true, sortOrder: 3)
        home.autoSwitch = true
        let lan = NetworkContext(ssid: nil, isEthernet: true, signatures: [Self.office])
        #expect(ProfileSwitcher.select(from: [fallback, home], for: lan)?.name == "Home")
        #expect(ProfileSwitcher.select(from: [fallback], for: lan)?.name == "Public")
    }

    @Test func twoKnownNetworksOfTwoProfilesGiveTheFirstInTheList() {
        #expect(pick(NetworkContext(signatures: [Self.homeWiFi, Self.office])) == "Home")
    }

    @Test func theSameNameBehindAnotherRouterFallsToTheFallback() {
        #expect(pick(NetworkContext(ssid: "Home", signatures: [Self.cafe])) == "Public")
    }

    @Test func aBoundProfileMatchesWithoutTheWiFiNameOrEthernet() {
        #expect(pick(NetworkContext(ssid: nil, isEthernet: false, signatures: [Self.office])) == "Work")
        #expect(pick(NetworkContext(ssid: nil, signatures: [Self.homeCable])) == "Home")
    }

    @Test func aBoundProfileNeedsACompleteSignature() {
        #expect(pick(NetworkContext(ssid: "Home")) == "Public")
        #expect(pick(NetworkContext(isEthernet: true)) == "Public")
    }

    @Test func anUnresolvedNetworkAlongsideAKnownOneDoesNotMatch() {
        let attacker = CIDR("172.20.10.0/28")!
        let context = NetworkContext(signatures: [Self.homeWiFi], subnets: [Self.homeWiFi.subnet, attacker])
        #expect(context.unresolvedSubnets == [attacker])
        #expect(pick(context) == "Public")
        #expect(pick(NetworkContext(signatures: [Self.homeWiFi], subnets: [Self.homeWiFi.subnet])) == "Home")
    }

    @Test func anIncompleteLookupOnTheSameNetworkIsTheSamePlace() {
        let full = NetworkContext(signatures: [Self.homeWiFi], subnets: [Self.homeWiFi.subnet])
        let incomplete = NetworkContext(signatures: [], subnets: [Self.homeWiFi.subnet])
        #expect(full.isSamePlace(as: incomplete) && incomplete.isSamePlace(as: full))
        #expect(!full.isSamePlace(as: NetworkContext(signatures: [], subnets: [CIDR("10.22.200.0/24")!])))
    }

    @Test func aBadSignatureInTheStoredBindingsIsDroppedNotEverything() throws {
        let keep = UUID(), lose = UUID()
        let good = String(decoding: try JSONEncoder().encode(Self.office), as: UTF8.self)
        let bad = #"{"subnet":"2405:4802:33:b330::/64","gatewayMAC":"3c:84:6a:01:02:03"}"#
        let json = #"[""# + keep.uuidString + #"",["# + good + "," + bad + #"],""# + lose.uuidString + #"",["# + bad + "]]"
        let bound = try #require(NetworkSignatures.decodeBindings(json))
        #expect(bound[keep] == [Self.office] && bound[lose] == nil)
        #expect(NetworkSignatures.decodeBindings("not json") == nil)
        #expect(NetworkSignatures.decodeBindings("[]") == [:])
    }

    @Test func unboundProfilesBehaveAsBefore() {
        let plain = [Profile(name: "Home", wifiNetworks: ["Home"], sortOrder: 0), Self.fallback]
        #expect(ProfileSwitcher.select(from: plain, for: NetworkContext(ssid: "Home"))?.name == "Home")
        #expect(ProfileSwitcher.select(from: plain, for: NetworkContext(ssid: "Other", signatures: [Self.cafe]))?.name == "Public")
    }

    @Test func autoSwitchOffNeverMatches() {
        var manual = Self.home
        manual.autoSwitch = false
        #expect(!manual.matches(NetworkContext(signatures: [Self.homeWiFi]), networks: [Self.homeWiFi]))
    }

    @Test func aVPNOnlyMacMatchesNothingBound() {
        #expect(pick(NetworkContext()) == "Public")
    }

    @Test func aSignatureRoundTripsAndRejectsABadOne() throws {
        let data = try JSONEncoder().encode(Self.office)
        #expect(try JSONDecoder().decode(NetworkSignature.self, from: data) == Self.office)
        let bad = #"{"subnet":"2405:4802:33:b330::/64","gatewayMAC":"3c:84:6a:01:02:03"}"#
        #expect(throws: DecodingError.self) { try JSONDecoder().decode(NetworkSignature.self, from: Data(bad.utf8)) }
    }
}

@Suite("Reading the network signatures") struct NetworkSignatureReadingTests {
    static let en0 = (name: "en0", subnet: CIDR("192.168.1.0/24")!)
    static let en14 = (name: "en14", subnet: CIDR("10.22.200.0/24")!)

    typealias Router = NetworkSignatures.Router

    static func service(_ interface: String, router: String, resolved: String?, mac: String?) -> [String: Any] {
        var value: [String: Any] = ["InterfaceName": interface, "Router": router]
        value["ARPResolvedIPAddress"] = resolved
        value["ARPResolvedHardwareAddress"] = mac
        return value
    }

    @Test func theRouterAndItsMACComeFromTheServiceEntry() {
        let value = Self.service("en0", router: "192.168.1.254", resolved: "192.168.1.254", mac: "3c:84:6a:1:2:3")
        #expect(NetworkSignatures.router(fromService: value) == Router(interface: "en0", address: "192.168.1.254", mac: "3c:84:6a:1:2:3"))
        #expect(NetworkSignatures.router(fromService: ["InterfaceName": "utun3"]) == nil)
    }

    @Test func aMACResolvedForAnotherAddressIsIgnored() {
        let stale = Self.service("en0", router: "192.168.1.254", resolved: "192.168.1.1", mac: "3c:84:6a:1:2:3")
        #expect(NetworkSignatures.router(fromService: stale)?.mac == nil)
    }

    @Test func eachInterfaceGetsItsOwnRouter() {
        let result = NetworkSignatures.build(
            subnets: [Self.en0, Self.en14],
            routers: [Router(interface: "en0", address: "192.168.1.254", mac: "3c:84:6a:1:2:3"),
                      Router(interface: "en14", address: "10.22.200.1", mac: "0:11:22:33:44:55"),
                      Router(interface: "en0", address: "10.22.200.1", mac: "aa:aa:aa:aa:aa:aa")])
        #expect(result.isIncomplete == false)
        #expect(result.signatures == [NetworkSignatureTests.sig("192.168.1.0/24", "3c:84:6a:1:2:3"),
                                      NetworkSignatureTests.sig("10.22.200.0/24", "0:11:22:33:44:55")])
    }

    @Test func aRouterWithoutAMACIsIncompleteNotMissing() {
        let result = NetworkSignatures.build(subnets: [Self.en0],
                                             routers: [Router(interface: "en0", address: "192.168.1.254", mac: nil)])
        #expect(result.signatures.isEmpty && result.isIncomplete)
    }

    @Test func aRouterOutsideTheSubnetOrNoRouterGivesNothing() {
        let outside = NetworkSignatures.build(subnets: [Self.en0],
                                              routers: [Router(interface: "en0", address: "10.0.0.1", mac: "3c:84:6a:1:2:3")])
        #expect(outside.signatures.isEmpty && !outside.isIncomplete)
        let none = NetworkSignatures.build(subnets: [Self.en0], routers: [])
        #expect(none.signatures.isEmpty && !none.isIncomplete)
    }

    @Test func aChangedMACIsTheSamePlaceButNotTheSameNetwork() {
        let a = NetworkContext(signatures: [NetworkSignatureTests.homeWiFi])
        let b = NetworkContext(signatures: [NetworkSignatureTests.sig("192.168.1.0/24", "aa:bb:cc:dd:ee:ff")])
        #expect(a.isSamePlace(as: b) && a != b)
        #expect(!a.isSamePlace(as: NetworkContext(signatures: [NetworkSignatureTests.office])))
    }
}
