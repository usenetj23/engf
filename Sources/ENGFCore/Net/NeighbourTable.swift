import Foundation

public struct Neighbour: Sendable, Codable, Hashable {
    public var ip: String
    public var mac: String?
    public var interface: String?
    public var isPermanent: Bool

    public init(ip: String, mac: String?, interface: String?, isPermanent: Bool) {
        self.ip = ip
        self.mac = mac
        self.interface = interface
        self.isPermanent = isPermanent
    }
}

public enum NeighbourTable {
    public static let maximumEntries = 4096
    private static let maximumBytes = 4 << 20

    public static func read() -> [Neighbour] {
        let own = ownAddresses()
        return [AF_INET, AF_INET6].flatMap { family in
            parse(dump(family: family), excluding: own) { index in
                var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
                guard if_indextoname(UInt32(index), &name) != nil else { return nil }
                return String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            }
        }
    }

    public static func ownAddresses(onNetworks: Bool = false) -> Set<IPAddress> {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        var found: Set<IPAddress> = []
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let pointer = entry.pointee.ifa_addr else { continue }
            let length = Int(pointer.pointee.sa_len)
            let bytes = pointer.withMemoryRebound(to: UInt8.self, capacity: length) { Array(UnsafeBufferPointer(start: $0, count: length)) }
            let address = Tool.socketAddress.bytes { $0.raw(bytes) }
            guard !address.isEmpty else { continue }
            let ip = IPAddress(rawBytes: address)
            if onNetworks, ip.isLinkLocal, entry.pointee.ifa_flags & UInt32(IFF_LOOPBACK) != 0 { continue }
            found.insert(ip)
        }
        return found
    }

    private static func dump(family: Int32) -> [UInt8] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, family, NET_RT_FLAGS, RTF_LLINFO]
        for _ in 0..<3 {
            var length = 0
            guard sysctl(&mib, 6, nil, &length, nil, 0) == 0, length > 0, length <= maximumBytes else { return [] }
            var buffer = [UInt8](repeating: 0, count: length + 4096)
            length = buffer.count
            if sysctl(&mib, 6, &buffer, &length, nil, 0) == 0 { return Array(buffer.prefix(length)) }
            guard errno == ENOMEM else { return [] }
        }
        return []
    }

    public static func parse(_ buffer: [UInt8], excluding own: Set<IPAddress> = [], interfaceName: (UInt16) -> String?) -> [Neighbour] {
        Tool.neighbours.read(room: buffer.count + 1024, { $0.list(own) { $0.raw($1.bytes) }; $0.raw(buffer) }) { r in
            r.list { r in
                guard let ip = r.text(), let mac = r.optionalText(), let index = r.number(UInt32.self), let isPermanent = r.flag() else { return nil }
                return Neighbour(ip: ip, mac: mac, interface: interfaceName(UInt16(truncatingIfNeeded: index)), isPermanent: isPermanent)
            }
        } ?? []
    }

    public static func devices(from neighbours: [Neighbour], at now: Date = Date()) -> [LanDevice] {
        let unusable = ["02:00:00:00:00:00", "00:00:00:00:00:00"]
        return neighbours.prefix(maximumEntries).compactMap { entry -> LanDevice? in
            guard let address = IPAddress(entry.ip), entry.mac != nil else { return nil }
            let mac = entry.mac.flatMap(OuiPrefix.canonicalMAC)
            guard mac != "FF:FF:FF:FF:FF:FF", !address.isMulticast else { return nil }
            let interface = entry.interface.flatMap { name in
                name.count < Int(IF_NAMESIZE) && name.allSatisfy { $0.isLetter || $0.isNumber } ? name : nil
            }
            return LanDevice(ip: entry.ip, interface: interface, mac: mac.flatMap { unusable.contains($0) ? nil : $0 },
                             source: address.isIPv6 ? .ndp : .arp, firstSeen: now,
                             flags: entry.isPermanent ? ["permanent"] : [])
        }
    }
}
