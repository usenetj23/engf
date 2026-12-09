import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("LAN map seeding") struct LANDiscoveryTests {
    @Test("route -n get default yields the gateway device")
    func gatewayFromRoute() {
        let out = """
        route to: default
        destination: default
               mask: default
            gateway: 192.168.1.254
          interface: en14
        """
        let device = AppModel.parseDefaultGateway(out)
        #expect(device?.ip == "192.168.1.254")
        #expect(device?.interface == "en14")
        #expect(device?.source == .gateway)
        #expect(device?.hostname == "Default gateway")
    }

    @Test("no gateway line, no device")
    func noGateway() {
        #expect(AppModel.parseDefaultGateway("route: writing to routing socket: not in table") == nil)
        #expect(AppModel.parseDefaultGateway("    gateway: \n") == nil)
    }
}
