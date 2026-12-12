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
        let table = [AF_INET, AF_INET6].flatMap { family in
            parse(dump(family: family)) { index in
                var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
                guard if_indextoname(UInt32(index), &name) != nil else { return nil }
                return String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            }
        }
        return excluding(ownAddresses(), from: table)
    }

    static func excluding(_ own: Set<IPAddress>, from table: [Neighbour]) -> [Neighbour] {
        table.filter { entry in IPAddress(entry.ip).map { !own.contains($0) } ?? false }
    }

    public static func ownAddresses() -> Set<IPAddress> {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        var found: Set<IPAddress> = []
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let pointer = entry.pointee.ifa_addr else { continue }
            let length = Int(pointer.pointee.sa_len)
            let bytes = pointer.withMemoryRebound(to: UInt8.self, capacity: length) { Array(UnsafeBufferPointer(start: $0, count: length)) }
            if let text = address(bytes), let ip = IPAddress(text) { found.insert(ip) }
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

    public static func parse(_ buffer: [UInt8], interfaceName: (UInt16) -> String?) -> [Neighbour] {
        let headerSize = MemoryLayout<rt_msghdr>.size
        var found: [Neighbour] = []
        var offset = 0
        while found.count < maximumEntries, offset + headerSize <= buffer.count {
            let header = buffer.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self) }
            let end = offset + Int(header.rtm_msglen)
            guard Int(header.rtm_msglen) >= headerSize, end <= buffer.count, Int32(header.rtm_version) == RTM_VERSION else { break }
            var cursor = offset + headerSize
            var addresses: [Int32: ArraySlice<UInt8>] = [:]
            for bit in 0..<Int32(RTAX_MAX) where header.rtm_addrs & (1 << bit) != 0 {
                guard cursor < end else { break }
                let length = Int(buffer[cursor])
                guard cursor + length <= end else { break }
                addresses[bit] = buffer[cursor..<(cursor + length)]
                cursor += length == 0 ? 4 : (length + 3) & ~3
            }
            offset = end
            guard let destination = addresses[RTAX_DST], let ip = address(Array(destination)) else { continue }
            let isLocal = header.rtm_flags & RTF_LOCAL != 0
            let isFixed = !ip.contains(":") && header.rtm_rmx.rmx_expire == 0
            found.append(Neighbour(ip: ip, mac: addresses[RTAX_GATEWAY].flatMap { hardwareAddress(Array($0)) },
                                   interface: interfaceName(header.rtm_index), isPermanent: isLocal || isFixed))
        }
        return found
    }

    private static func address(_ bytes: [UInt8]) -> String? {
        guard bytes.count >= 2 else { return nil }
        if Int32(bytes[1]) == AF_INET, bytes.count >= 8 {
            return bytes[4..<8].map(String.init).joined(separator: ".")
        }
        guard Int32(bytes[1]) == AF_INET6, bytes.count >= 24 else { return nil }
        var raw = Array(bytes[8..<24])
        if raw[0] == 0xfe, raw[1] & 0xc0 == 0x80 { raw[2] = 0; raw[3] = 0 }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard raw.withUnsafeBytes({ inet_ntop(AF_INET6, $0.baseAddress, &text, socklen_t(INET6_ADDRSTRLEN)) }) != nil else { return nil }
        return String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func hardwareAddress(_ bytes: [UInt8]) -> String? {
        guard bytes.count >= 8, Int32(bytes[1]) == AF_LINK, bytes[6] == 6 else { return nil }
        let start = 8 + Int(bytes[5])
        guard start + 6 <= bytes.count else { return nil }
        return bytes[start..<(start + 6)].map { String(format: "%02X", $0) }.joined(separator: ":")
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
