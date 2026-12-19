import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite struct InterfaceResolverDifferentialTests {
    static func ownAddresses() -> [String] {
        var found: [String] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let address = entry.pointee.ifa_addr, let text = InterfaceInventory.numeric(address) else { continue }
            found.append(text)
        }
        return found
    }

    @Test func answersAsBefore() {
        let ours = InterfaceResolver(), theirs = ReferenceInterfaceResolver()
        let own = Self.ownAddresses()
        var neighbours: [String] = []
        for text in own {
            guard let address = IPAddress(text), address.isIPv4 else { continue }
            var bytes = address.bytes
            for last: UInt8 in [0, 1, 2, 254, 255] { bytes[3] = last; neighbours.append(IPAddress(rawBytes: bytes).description) }
        }
        let others = ["127.0.0.1", "8.8.8.8", "1.1.1.1", "10.255.255.1", "192.168.255.255", "224.0.0.251", "255.255.255.255", "::1",
                      "2001:4860:4860::8888", "fe80::1", "ff02::fb", "not an address"]
        for address in own + neighbours + others {
            #expect(ours.interface(forLocalAddress: address) == theirs.interface(forLocalAddress: address), "\(address)")
            #expect(ours.isOnLocalSubnet(address) == theirs.isOnLocalSubnet(address), "\(address)")
            #expect(ours.isOnLinkSubnet(address) == theirs.isOnLinkSubnet(address), "\(address)")
            #expect(ours.isSubnetBroadcast(address) == theirs.isSubnetBroadcast(address), "\(address)")
            #expect(ours.interface(routingTo: address) == theirs.interface(routingTo: address), "\(address)")
        }
        #expect(ours.linkSubnets().map(\.name) == theirs.linkSubnets().map(\.name))
        #expect(ours.linkSubnets().map(\.subnet) == theirs.linkSubnets().map(\.subnet))
        for name in ["en0", "en1", "lo0", "utun3", "bridge100", "awdl0", "ipsec0", ""] {
            #expect(ours.interface(named: name) == theirs.interface(named: name), "\(name)")
        }
    }

    @Test func netmasksAsBefore() {
        var random = SystemRandomNumberGenerator()
        for _ in 0..<20_000 {
            let count = Bool.random(using: &random) ? 4 : 16
            let prefix = Int.random(in: 0...(count * 8), using: &random)
            var mask = (0..<count).map { index in UInt8(truncatingIfNeeded: 0xff << (8 - min(8, max(0, prefix - index * 8)))) }
            if Int.random(in: 0..<3, using: &random) == 0 { mask[Int.random(in: 0..<count, using: &random)] ^= UInt8(1) << UInt8.random(in: 0...7, using: &random) }
            #expect(InterfaceResolver.prefixLength(ofMask: mask) == ReferenceInterfaceResolver.prefixLength(ofMask: mask), "\(mask)")
        }
    }
}
