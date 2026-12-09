import Testing
@testable import ENGFCore

@Suite("VPN configurations") struct VPNServersTests {
    @Test func readsTheServerAndPortsOfEachKind() {
        #expect(VPNServer.make(name: "a", type: "PPP", over: "L2TP", remoteAddress: "203.0.113.7")?.ports == [500, 4500, 1701])
        let wireguard = VPNServer.make(name: "b", type: "VPN", over: "com.wireguard.macos", remoteAddress: "vpn.example.com:51820")
        #expect(wireguard?.server == "vpn.example.com")
        #expect(wireguard?.ports == [51820])
        #expect(VPNServer.make(name: "c", type: "VPN", over: "com.wireguard.macos", remoteAddress: "[2001:db8::1]:51820")?.server == "2001:db8::1")
    }

    @Test func leavesOutWhatItCannotDescribe() {
        #expect(VPNServer.make(name: "a", type: "VPN", over: "com.example.other", remoteAddress: "203.0.113.7") == nil)
        #expect(VPNServer.make(name: "b", type: "PPP", over: "L2TP", remoteAddress: " ") == nil)
        #expect(VPNServer(name: "c", server: "not a host", ports: [1]).matcher == nil)
    }
}
