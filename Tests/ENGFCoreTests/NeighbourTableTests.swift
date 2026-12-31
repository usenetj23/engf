import Foundation
import Testing
@testable import ENGFCore

@Suite("Neighbour table") struct NeighbourTableTests {
    static func ipv4(_ address: [UInt8]) -> [UInt8] { [16, UInt8(AF_INET), 0, 0] + address + [UInt8](repeating: 0, count: 8) }

    static func link(_ mac: [UInt8], name: String = "en0") -> [UInt8] {
        let data = Array(name.utf8) + mac
        return [UInt8(8 + data.count), UInt8(AF_LINK), 4, 0, 6, UInt8(name.utf8.count), UInt8(mac.count), 0] + data
    }

    static func message(_ addresses: [[UInt8]], expire: Int32, flags: Int32 = RTF_LLINFO) -> [UInt8] {
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_index = 4
        header.rtm_flags = flags
        header.rtm_addrs = (1 << Int32(addresses.count)) - 1
        header.rtm_rmx.rmx_expire = expire
        let body = addresses.flatMap { $0 + [UInt8](repeating: 0, count: (4 - $0.count % 4) % 4) }
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + body.count)
        return withUnsafeBytes(of: header) { Array($0) } + body
    }

    static func parse(_ buffer: [UInt8]) -> [Neighbour] { NeighbourTable.parse(buffer) { _ in "en0" } }

    @Test func readsTheAddressTheMACAndWhetherItIsPermanent() {
        let buffer = Self.message([Self.ipv4([192, 168, 1, 7]), Self.link([0x3c, 0x84, 0x6a, 1, 2, 3])], expire: 100)
            + Self.message([Self.ipv4([224, 0, 0, 251]), Self.link([1, 0, 0x5e, 0, 0, 0xfb])], expire: 0)
            + Self.message([Self.ipv4([192, 168, 1, 9]), Self.link([])], expire: 100)
        #expect(Self.parse(buffer) == [
            Neighbour(ip: "192.168.1.7", mac: "3C:84:6A:01:02:03", interface: "en0", isPermanent: false),
            Neighbour(ip: "224.0.0.251", mac: "01:00:5E:00:00:FB", interface: "en0", isPermanent: true),
            Neighbour(ip: "192.168.1.9", mac: nil, interface: "en0", isPermanent: false),
        ])
    }

    @Test func aLinkLocalAddressLosesTheEmbeddedInterfaceIndex() {
        var raw = [UInt8](repeating: 0, count: 16)
        raw[0] = 0xfe; raw[1] = 0x80; raw[3] = 4; raw[15] = 1
        let destination = [28, UInt8(AF_INET6), 0, 0, 0, 0, 0, 0] + raw + [0, 0, 0, 0]
        let entry = Self.parse(Self.message([destination, Self.link([0x3c, 0x84, 0x6a, 1, 2, 3])], expire: 0)).first
        #expect(entry?.ip == "fe80::1" && entry?.isPermanent == false)
    }

    @Test func damagedInputStopsInsteadOfCrashing() {
        let good = Self.message([Self.ipv4([192, 168, 1, 7]), Self.link([1, 2, 3, 4, 5, 6])], expire: 1)
        for length in 0..<good.count { #expect(Self.parse(Array(good.prefix(length))).isEmpty) }
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<500 {
            var noisy = good
            for _ in 0..<6 { noisy[Int.random(in: 0..<noisy.count, using: &generator)] = UInt8.random(in: .min ... .max, using: &generator) }
            _ = Self.parse(noisy)
        }
    }

    @Test func thisMacsOwnAddressesAreNotNeighbours() {
        let table = [5, 7].flatMap { Self.message([Self.ipv4([192, 168, 1, $0]), Self.link([1, 2, 3, 4, 5, 6])], expire: 1) }
        let own: Set<IPAddress> = [IPAddress("fe80::1")!, IPAddress("192.168.1.5")!]
        #expect(NeighbourTable.parse(table, excluding: own) { _ in "en0" }.map(\.ip) == ["192.168.1.7"])
    }

    @Test func devicesAreRebuiltAndHiddenOrBroadcastAddressesDropped() {
        let devices = NeighbourTable.devices(from: [
            Neighbour(ip: "192.168.1.7", mac: "3c:84:6a:1:2:3", interface: "en0", isPermanent: false),
            Neighbour(ip: "192.168.1.8", mac: "02:00:00:00:00:00", interface: "en0; rm", isPermanent: false),
            Neighbour(ip: "192.168.1.255", mac: "ff:ff:ff:ff:ff:ff", interface: "en0", isPermanent: false),
            Neighbour(ip: "not an address", mac: nil, interface: nil, isPermanent: false),
            Neighbour(ip: "ff02::1", mac: "33:33:00:00:00:01", interface: "en0", isPermanent: true),
        ])
        #expect(devices.map(\.ip) == ["192.168.1.7", "192.168.1.8"])
        #expect(devices.map(\.mac) == ["3C:84:6A:01:02:03", nil])
        #expect(devices.map(\.interface) == ["en0", nil])
    }
}

@Suite("LAN networks") struct LanNetworkTests {
    @Test func aBroadcastAddressIsNoDevice() {
        let subnets = [CIDR("192.168.1.0/24")!]
        #expect(LanNetwork.isBroadcast("192.168.1.255", of: subnets))
        #expect(!LanNetwork.isBroadcast("192.168.1.254", of: subnets) && !LanNetwork.isBroadcast("10.0.0.255", of: subnets))
    }

    @Test func mergingKeepsEveryWayADeviceWasDetected() {
        let merged = LanDevices.merge(LanDevice(ip: "192.168.1.7", source: .arp), LanDevice(ip: "192.168.1.7", source: .mdns))
        #expect(merged.sources == [.arp, .mdns] && merged.source == .arp)
    }

    @Test func theSmallestNetworkWinsAndPublicOnesAreLeftOut() {
        let networks = LanNetwork.build(objects: [
            HostGroup(name: "Plant", entries: ["10.0.0.0/8"], kind: .network),
            HostGroup(name: "PLCs", entries: ["10.1.2.0/24"], kind: .network),
            HostGroup(name: "Public", entries: ["203.0.113.0/24"], kind: .network),
        ], subnets: [CIDR("192.168.1.0/24")!])
        #expect(networks.map(\.name) == ["Plant", "PLCs", "192.168.1.0/24"])
        #expect(LanNetwork.containing("10.1.2.3", in: networks)?.name == "PLCs")
        #expect(LanNetwork.containing("10.9.0.1", in: networks)?.name == "Plant")
        #expect(LanNetwork.containing("192.168.1.5", in: networks)?.name == "192.168.1.0/24")
        #expect(LanNetwork.containing("8.8.8.8", in: networks) == nil)
    }
}
