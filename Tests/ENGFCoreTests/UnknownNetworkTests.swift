import Foundation
import Testing
@testable import ENGFCore

@Suite("Unknown networks") struct UnknownNetworkTests {
    private func sig(_ subnet: String, _ mac: String) -> NetworkSignature { NetworkSignature(subnet: CIDR(subnet)!, gatewayMAC: mac)! }
    private var home: NetworkSignature { sig("192.168.1.0/24", "3c:84:6a:01:02:03") }
    private var cafe: NetworkSignature { sig("172.20.10.0/24", "aa:bb:cc:dd:ee:ff") }
    private let fallback = Profile(name: "Public", isFallback: true)
    private let homeProfile = Profile(name: "Home", wifiNetworks: [], autoSwitch: true)

    private func unknown(_ network: NetworkContext, bound: [UUID: Set<NetworkSignature>] = [:], profiles: [Profile]? = nil) -> Bool {
        ProfileSwitcher.isUnknown(network, profiles: profiles ?? [fallback, homeProfile], networks: bound)
    }

    @Test func aNetworkNoProfileIsBoundToIsUnknown() {
        #expect(unknown(NetworkContext(signatures: [cafe])))
    }

    @Test func aBoundNetworkIsKnown() {
        #expect(!unknown(NetworkContext(signatures: [home]), bound: [homeProfile.id: [home]]))
    }

    @Test func oneUnboundNetworkAmongBoundOnesMakesItUnknown() {
        #expect(unknown(NetworkContext(signatures: [home, cafe]), bound: [homeProfile.id: [home]]))
    }

    @Test func nothingIsAskedBeforeTheNetworkIsIdentified() {
        #expect(!unknown(NetworkContext(signatures: [])))
        #expect(!unknown(NetworkContext(signatures: [cafe], subnets: [CIDR("10.0.0.0/24")!])))
    }

    @Test func aNetworkAProfileRecognisesByNameIsKnown() {
        let named = Profile(name: "Office", wifiNetworks: ["Corp"], autoSwitch: true)
        #expect(!unknown(NetworkContext(ssid: "Corp", signatures: [cafe]), profiles: [fallback, named]))
    }

    @Test func withoutAFallbackTheCurrentProfileIsKept() {
        #expect(unknown(NetworkContext(signatures: [cafe]), profiles: [homeProfile]))
    }
}
