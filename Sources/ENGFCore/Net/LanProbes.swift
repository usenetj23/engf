import Foundation

public struct LanFinding: Sendable, Codable, Hashable {
    public var ip: String?
    public var mac: String?
    public var source: LanDeviceSource
    public var about: LanDescription

    public init(ip: String?, mac: String? = nil, source: LanDeviceSource, about: LanDescription = LanDescription()) {
        self.ip = ip
        self.mac = mac
        self.source = source
        self.about = about
    }
}

public enum LanProbes {

    public static func echoRequest(sequence: UInt16) -> [UInt8] {
        var packet: [UInt8] = [8, 0, 0, 0, 0x65, 0x4e, UInt8(sequence >> 8), UInt8(sequence & 0xff)]
        var sum: UInt32 = 0
        for index in stride(from: 0, to: packet.count, by: 2) { sum += UInt32(packet[index]) << 8 | UInt32(packet[index + 1]) }
        while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
        let checksum = ~UInt16(sum)
        packet[2] = UInt8(checksum >> 8); packet[3] = UInt8(checksum & 0xff)
        return packet
    }

    public static func isEchoReply(_ bytes: [UInt8]) -> Bool {
        guard let first = bytes.first else { return false }
        let start = first >> 4 == 4 ? Int(first & 0x0f) * 4 : 0
        return bytes.count >= start + 8 && bytes[start] == 0
    }


    public static let netBIOSQuery: [UInt8] = [0x65, 0x4e, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32, 0x43, 0x4b]
        + [UInt8](repeating: 0x41, count: 30) + [0, 0, 0x21, 0, 1]

    public static func netBIOS(_ bytes: [UInt8]) -> (name: String?, mac: String?)? {
        let start = 56
        guard bytes.count > start, bytes[47] == 0x21 else { return nil }
        let count = Int(bytes[start]), end = start + 1 + count * 18
        guard count > 0, end + 6 <= bytes.count else { return nil }
        var name: String?
        for index in 0..<count {
            let entry = start + 1 + index * 18
            if bytes[entry + 15] == 0, bytes[entry + 16] & 0x80 == 0, name == nil {
                name = LanDescription.clean(String(decoding: bytes[entry..<(entry + 15)], as: UTF8.self))
            }
        }
        let mac = bytes[end..<(end + 6)]
        return (name, mac.allSatisfy { $0 == 0 } ? nil : mac.map { String(format: "%02X", $0) }.joined(separator: ":"))
    }


    public static let snmpQuery: [UInt8] = [0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06] + Array("public".utf8)
        + [0xa0, 0x1c, 0x02, 0x04, 0x65, 0x4e, 0x47, 0x46, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
           0x06, 0x08] + sysDescrOID + [0x05, 0x00]
    private static let sysDescrOID: [UInt8] = [0x2b, 6, 1, 2, 1, 1, 1, 0]

    public static func snmpDescription(_ bytes: [UInt8]) -> String? {
        guard bytes.count > sysDescrOID.count,
              let found = (0...(bytes.count - sysDescrOID.count)).first(where: { Array(bytes[$0..<($0 + sysDescrOID.count)]) == sysDescrOID })
        else { return nil }
        var offset = found + sysDescrOID.count
        guard offset + 2 <= bytes.count, bytes[offset] == 0x04 else { return nil }
        var length = Int(bytes[offset + 1]); offset += 2
        if length & 0x80 != 0 {
            let size = length & 0x7f
            guard (1...2).contains(size), offset + size <= bytes.count else { return nil }
            length = bytes[offset..<(offset + size)].reduce(0) { $0 << 8 | Int($1) }
            offset += size
        }
        guard offset + length <= bytes.count else { return nil }
        return LanDescription.clean(String(decoding: bytes[offset..<(offset + length)], as: UTF8.self))
    }


    public static let ssdpQuery = Array("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n".utf8)
    public static let httpQuery = Array("HEAD / HTTP/1.0\r\n\r\n".utf8)

    public static func server(_ bytes: [UInt8]) -> String? {
        for line in String(decoding: bytes.prefix(2048), as: UTF8.self).split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2, parts[0].lowercased() == "server" { return LanDescription.clean(String(parts[1])) }
        }
        return nil
    }

    public static func ssh(_ bytes: [UInt8]) -> LanDescription? {
        guard let line = String(decoding: bytes.prefix(256), as: UTF8.self).split(whereSeparator: \.isNewline).first,
              line.hasPrefix("SSH-") else { return nil }
        let software = line.split(separator: "-", maxSplits: 2).dropFirst(2).first.map(String.init)
        let system = ["Ubuntu", "Debian", "Raspbian", "FreeBSD", "Windows"].first { line.contains($0) }
        let router = line.contains("ROSSSH") ? "RouterOS" : nil
        return LanDescription(model: software?.split(separator: " ").first.map(String.init), os: router ?? system)
    }


    public static let modbusQuery: [UInt8] = [0x65, 0x4e, 0, 0, 0, 5, 1, 0x2b, 0x0e, 0x01, 0x00]

    public static func modbus(_ bytes: [UInt8]) -> LanDescription? {
        guard bytes.count >= 14, bytes[7] == 0x2b, bytes[8] == 0x0e else { return nil }
        var objects: [UInt8: String] = [:]
        var offset = 14
        for _ in 0..<min(Int(bytes[13]), 16) {
            guard offset + 2 <= bytes.count, offset + 2 + Int(bytes[offset + 1]) <= bytes.count else { break }
            let end = offset + 2 + Int(bytes[offset + 1])
            objects[bytes[offset]] = String(decoding: bytes[(offset + 2)..<end], as: UTF8.self)
            offset = end
        }
        return LanDescription(vendor: objects[0], kind: "Modbus device", model: objects[1], os: objects[2])
    }

    public static let identityQuery: [UInt8] = [0x63] + [UInt8](repeating: 0, count: 23)

    public static func identity(_ bytes: [UInt8]) -> LanDescription? {
        guard bytes.count >= 63, bytes[0] == 0x63, bytes[26] == 0x0c else { return nil }
        let revision = "\(bytes[56]).\(bytes[57])"
        let length = Int(bytes[62])
        guard 63 + length <= bytes.count else { return nil }
        return LanDescription(kind: "EtherNet/IP device", model: String(decoding: bytes[63..<(63 + length)], as: UTF8.self),
                              os: "Firmware \(revision)")
    }


    public static let mndpPort: UInt16 = 5678
    public static let mndpQuery: [UInt8] = [0, 0, 0, 0]

    public static func mndp(_ bytes: [UInt8]) -> (mac: String?, about: LanDescription)? {
        var fields: [UInt16: [UInt8]] = [:]
        var offset = 4
        while offset + 4 <= bytes.count {
            let type = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
            let end = offset + 4 + (Int(bytes[offset + 2]) << 8 | Int(bytes[offset + 3]))
            guard end <= bytes.count else { break }
            fields[type] = Array(bytes[(offset + 4)..<end])
            offset = end
        }
        guard fields[5] != nil || fields[7] != nil else { return nil }
        func text(_ type: UInt16) -> String? { fields[type].map { String(decoding: $0, as: UTF8.self) } }
        let mac = fields[1].flatMap { $0.count == 6 ? $0.map { String(format: "%02X", $0) }.joined(separator: ":") : nil }
        return (mac, LanDescription(name: text(5), vendor: text(8), kind: "Router", model: text(12),
                                    os: text(7).map { "RouterOS \($0)" }))
    }
}
