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

    func incoming(_ app: AppIdentity = resolver, ip: String = "10.22.200.144", port: UInt16 = 5353, localPort: UInt16 = 5353,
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
        let request = ConnectionRequest(app: Self.resolver, host: nil, ip: "10.22.200.144", port: 5353, transport: .udp,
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
        #expect(order == [LocalDiscovery.ruleID, Self.blockAll.id])
        let profile = Profile(name: "Home", enabledGroupIDs: [F.group.id, Self.group.id])
        let e = RuleEngine(.init(rules: rules, groups: [F.group, Self.group], profile: profile, order: order))
        #expect(e.evaluate(incoming()).source == .rule(LocalDiscovery.ruleID))
    }

    @Test func identifiersAreStableSoTheGroupIsNeverDuplicated() {
        let rules = LocalDiscovery.rules(createdAt: F.t0)
        #expect(rules.map(\.id) == [LocalDiscovery.ruleID] && rules.allSatisfy { $0.groupID == LocalDiscovery.groupID })
        #expect(rules[0].condition.verifiedOnly)
    }
}
