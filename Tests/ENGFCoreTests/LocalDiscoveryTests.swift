import Foundation
import Testing
@testable import ENGFCore

@Suite("Local network discovery") struct LocalDiscoveryTests {
    typealias F = Fx

    static let group = LocalDiscovery.group(sortOrder: 1)
    static let resolver = AppIdentity(name: "mDNSResponder", bundleID: nil, path: "/usr/sbin/mDNSResponder", signing: .apple)
    static let impostor = AppIdentity(name: "mDNSResponder", bundleID: nil, path: "/tmp/mDNSResponder", signing: .adHoc)
    static let blockAll = F.rule(.ask, direction: .both)

    func engine(profileDeny: Bool = false) -> RuleEngine {
        let profile = Profile(name: "Home", incomingDefault: profileDeny ? .deny : .allow, enabledGroupIDs: [F.group.id, Self.group.id])
        return F.engine(LocalDiscovery.rules(createdAt: F.t0) + [Self.blockAll], groups: [F.group, Self.group], profile: profile)
    }

    func incoming(_ app: AppIdentity = resolver, ip: String = "10.87.200.144", port: UInt16 = 5353, localPort: UInt16 = 5353,
                  transport: TransportProtocol = .udp) -> ConnectionRequest {
        ConnectionRequest(app: app, host: nil, ip: ip, port: port, transport: transport, direction: .incoming, onLocalSubnet: true,
                          localPort: localPort)
    }

    @Test func bonjourFromTheLocalNetworkPassesACatchAllAskRule() {
        let v = engine().evaluate(incoming())
        #expect(v.action == .allow && v.source == .rule(LocalDiscovery.ruleID))
        #expect(engine().evaluate(incoming(ip: "fe80::1445:e7af:397e:97c")).action == .allow)
    }

    @Test func nothingElseFromTheLocalNetworkIsOpened() {
        let e = engine()
        #expect(e.evaluate(incoming(localPort: 137, transport: .udp)).action == .ask)
        #expect(e.evaluate(incoming(port: 49152, localPort: 5353, transport: .tcp)).action == .ask)
        #expect(e.evaluate(incoming(F.safari)).action == .ask)
    }

    static let rapportd = AppIdentity(name: "rapportd", bundleID: nil, path: "/usr/libexec/rapportd", signing: .apple)
    static let airPlay = AppIdentity(name: "AirPlay Receiver", bundleID: "com.apple.airplay.receiver",
                                     path: "/System/Library/CoreServices/AirPlay Receiver.app/Contents/MacOS/AirPlay Receiver", signing: .apple)

    @Test func continuityAndAirPlayFromTheLocalNetworkPass() {
        let e = engine()
        for port: UInt16 in [49152, 52217] {
            let v = e.evaluate(incoming(Self.rapportd, port: 50000, localPort: port, transport: .tcp))
            #expect(v.action == .allow && v.source == .rule(LocalDiscovery.rapportRuleID))
        }
        for port in LocalDiscovery.airPlayPorts {
            #expect(e.evaluate(incoming(Self.airPlay, port: 50000, localPort: port, transport: .tcp)).action == .allow)
        }
        #expect(e.evaluate(incoming(Self.airPlay, port: 50000, localPort: 8080, transport: .tcp)).action == .ask)
    }

    @Test func continuityAndAirPlayNeedTheAppleProgramAndTheLocalNetwork() {
        let e = engine()
        let fake = AppIdentity(name: "rapportd", bundleID: nil, path: "/tmp/rapportd", signing: .adHoc)
        #expect(e.evaluate(incoming(fake, port: 50000, localPort: 49152, transport: .tcp)).action == .ask)
        #expect(e.evaluate(incoming(Self.rapportd, ip: "203.0.113.9", port: 50000, localPort: 49152, transport: .tcp)).action == .ask)
        #expect(e.evaluate(incoming(Self.rapportd, port: 50000, localPort: 49152, transport: .udp)).action == .ask)
    }

    @Test func netBIOSFromTheLocalNetworkIsDeniedWithoutAsking() {
        let netbiosd = AppIdentity(name: "netbiosd", bundleID: nil, path: "/usr/sbin/netbiosd", signing: .apple)
        for port: UInt16 in [137, 138] {
            let v = engine().evaluate(incoming(netbiosd, ip: "192.168.1.16", port: 50000, localPort: port, transport: .udp))
            #expect(v.action == .deny && v.source == .rule(LocalDiscovery.netBIOSRuleIDs[Int(port) - 137]))
        }
        #expect(engine().evaluate(incoming(netbiosd, ip: "192.168.1.16", port: 50000, localPort: 139, transport: .udp)).action == .ask)
        #expect(engine().evaluate(incoming(netbiosd, ip: "203.0.113.9", port: 50000, localPort: 137, transport: .udp)).action == .ask)
    }

    @Test func onlyAppleSignedResolverQualifies() {
        #expect(engine().evaluate(incoming(Self.impostor)).action == .ask)
    }

    @Test func theRealPathWithoutAnAppleSignatureDoesNotQualify() {
        let adHoc = AppIdentity(name: "mDNSResponder", bundleID: nil, path: "/usr/sbin/mDNSResponder", signing: .adHoc)
        let unsigned = AppIdentity(name: "mDNSResponder", bundleID: nil, path: "/usr/sbin/mDNSResponder", signing: CodeSigning(kind: .unsigned))
        #expect(engine().evaluate(incoming(adHoc)).action == .ask)
        #expect(engine().evaluate(incoming(unsigned)).action == .ask)
    }

    @Test func aFlowWithoutALocalPortIsNotCovered() {
        let request = ConnectionRequest(app: Self.resolver, host: nil, ip: "10.87.200.144", port: 5353, transport: .udp,
                                        direction: .incoming, onLocalSubnet: true, localPort: nil)
        #expect(engine().evaluate(request).action == .ask)
    }

    @Test func theInternetIsNotTheLocalNetwork() {
        #expect(engine().evaluate(incoming(ip: "203.0.113.9")).action == .ask)
    }

    @Test func theGroupIsOffWhereTheProfileDoesNotEnableIt() {
        let profile = Profile(name: "Cafe", incomingDefault: .deny, enabledGroupIDs: [F.group.id])
        let e = F.engine(LocalDiscovery.rules(createdAt: F.t0) + [Self.blockAll], groups: [F.group, Self.group], profile: profile)
        #expect(e.evaluate(incoming()).action == .ask)
    }

    @Test func topToBottomPlacesTheRuleAboveACatchAllAskRule() {
        let rules = LocalDiscovery.rules(createdAt: F.t0) + [Self.blockAll]
        let order = EvaluationOrder.reconciled([Self.blockAll.id], rules: rules, blocklists: [], section: { _ in nil })
        #expect(order.last == Self.blockAll.id && Set(order.dropLast()) == Set(LocalDiscovery.rules(createdAt: F.t0).map(\.id)))
        let profile = Profile(name: "Home", enabledGroupIDs: [F.group.id, Self.group.id])
        let e = RuleEngine(.init(rules: rules, groups: [F.group, Self.group], profile: profile, order: order))
        #expect(e.evaluate(incoming()).source == .rule(LocalDiscovery.ruleID))
    }

    @Test func identifiersAreStableSoTheGroupIsNeverDuplicated() {
        let rules = LocalDiscovery.rules(createdAt: F.t0)
        let ids = [LocalDiscovery.ruleID, LocalDiscovery.rapportRuleID] + LocalDiscovery.airPlayRuleIDs + LocalDiscovery.netBIOSRuleIDs
        #expect(rules.map(\.id) == ids && Set(ids).count == 6 && rules.allSatisfy { $0.groupID == LocalDiscovery.groupID })
        #expect(rules.allSatisfy { $0.condition.direction == .incoming && $0.condition.server == .network(.localNetwork) })
        #expect(rules.filter { $0.action == .allow }.allSatisfy { $0.condition.verifiedOnly })
    }
}
