import Foundation

public struct LanNetwork: Sendable, Hashable {
    public var name: String
    public var blocks: [CIDR]

    public init(name: String, blocks: [CIDR]) {
        self.name = name
        self.blocks = blocks
    }

    private var addressCount: Double { blocks.reduce(0) { $0 + pow(2, Double($1.network.bitWidth - $1.prefixLength)) } }

    public static func isPrivate(_ address: IPAddress) -> Bool {
        let bytes = address.bytes
        guard address.isIPv4, bytes.count == 4 else { return false }
        return bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) || (bytes[0] == 192 && bytes[1] == 168)
    }

    public static func build(objects: [HostGroup], subnets: [CIDR]) -> [LanNetwork] {
        let named = objects.compactMap { object -> LanNetwork? in
            let blocks = object.matchers.compactMap { matcher -> CIDR? in
                guard case .cidr(let block) = matcher, block.prefixLength < 32, isPrivate(block.network) else { return nil }
                return block
            }
            return blocks.isEmpty ? nil : LanNetwork(name: object.name, blocks: blocks)
        }
        return named + subnets.filter { $0.network.isIPv4 }.sorted { "\($0)" < "\($1)" }
            .map { LanNetwork(name: "\($0.network.description)/\($0.prefixLength)", blocks: [$0]) }
    }

    public static func isBroadcast(_ ip: String, of subnets: [CIDR]) -> Bool {
        guard let address = IPAddress(ip), address.isIPv4 else { return false }
        return subnets.contains { subnet in
            guard subnet.network.isIPv4, subnet.prefixLength < 31, subnet.contains(address) else { return false }
            let host = UInt32.max >> UInt32(subnet.prefixLength)
            return address.bytes.reduce(UInt32(0)) { $0 << 8 | UInt32($1) } & host == host
        }
    }

    public static func containing(_ ip: String, in networks: [LanNetwork]) -> LanNetwork? {
        guard let address = IPAddress(ip) else { return nil }
        return networks.filter { network in network.blocks.contains { $0.contains(address) } }
            .min { $0.addressCount < $1.addressCount }
    }
}
