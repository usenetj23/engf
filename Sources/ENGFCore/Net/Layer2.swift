import Foundation

public enum Layer2 {
    private static func text(_ bytes: ArraySlice<UInt8>) -> String { String(decoding: bytes, as: UTF8.self) }
    private static func mac(_ bytes: ArraySlice<UInt8>) -> String { bytes.map { String(format: "%02X", $0) }.joined(separator: ":") }
    private static func ipv4(_ bytes: ArraySlice<UInt8>) -> String { bytes.map(String.init).joined(separator: ".") }
    private static func number(_ bytes: ArraySlice<UInt8>) -> Int { bytes.reduce(0) { $0 << 8 | Int($1) } }

    public static let identifyRequest: [UInt8] = {
        let frame: [UInt8] = [0x01, 0x0e, 0xcf, 0, 0, 0] + [0, 0, 0, 0, 0, 0] + [0x88, 0x92, 0xfe, 0xfe, 5, 0, 0x65, 0x4e, 0x47, 0x46,
                                                                                  0, 1, 0, 4, 0xff, 0xff, 0, 0]
        return frame + [UInt8](repeating: 0, count: max(0, 60 - frame.count))
    }()

    public static func finding(frame: [UInt8]) -> LanFinding? {
        guard frame.count >= 18 else { return nil }
        let type = number(frame[12..<14])
        if type == 0x88cc { return lldp(frame) }
        if type == 0x8892 { return dcp(frame) }
        if type == 0x0800 { return mndp(frame) }
        if type <= 1500, frame.count > 26, Array(frame[14..<22]) == [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00] { return cdp(frame) }
        return nil
    }

    public static func discoveryRequest(from source: [UInt8]) -> [UInt8] {
        var header: [UInt8] = [0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0] + source + [255, 255, 255, 255]
        var sum = stride(from: 0, to: header.count, by: 2).reduce(0) { $0 + number(header[$1..<($1 + 2)]) }
        while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
        header[10] = UInt8((~sum >> 8) & 0xff); header[11] = UInt8(~sum & 0xff)
        let port = [UInt8(LanProbes.mndpPort >> 8), UInt8(LanProbes.mndpPort & 0xff)]
        let udp: [UInt8] = port + port + [0, 12, 0, 0] + LanProbes.mndpQuery
        let frame = [UInt8](repeating: 0xff, count: 6) + [UInt8](repeating: 0, count: 6) + [0x08, 0x00] + header + udp
        return frame + [UInt8](repeating: 0, count: max(0, 60 - frame.count))
    }

    private static func mndp(_ frame: [UInt8]) -> LanFinding? {
        guard frame.count >= 42, frame[23] == 17 else { return nil }
        let udp = 14 + Int(frame[14] & 0x0f) * 4
        guard udp >= 34, udp + 8 <= frame.count, number(frame[(udp + 2)..<(udp + 4)]) == Int(LanProbes.mndpPort) else { return nil }
        let end = udp + number(frame[(udp + 4)..<(udp + 6)])
        guard end >= udp + 8, end <= frame.count, let found = LanProbes.mndp(Array(frame[(udp + 8)..<end])) else { return nil }
        let ip = ipv4(frame[26..<30])
        return LanFinding(ip: ip == "0.0.0.0" ? nil : ip, mac: found.mac ?? mac(frame[6..<12]), source: .mndp, about: found.about)
    }

    private static func lldp(_ frame: [UInt8]) -> LanFinding? {
        var offset = 14, ip: String?, name: String?, description: String?, kind: String?
        while offset + 2 <= frame.count {
            let type = Int(frame[offset] >> 1), length = Int(frame[offset] & 1) << 8 | Int(frame[offset + 1])
            let end = offset + 2 + length
            guard type != 0, end <= frame.count else { break }
            let value = frame[(offset + 2)..<end]
            let first = value.startIndex
            switch type {
            case 5: name = text(value)
            case 6: description = text(value)
            case 7 where length >= 4:
                let enabled = number(value[(first + 2)..<(first + 4)])
                kind = enabled & 0x10 != 0 ? "Router" : enabled & 0x08 != 0 ? "Access point" : enabled & 0x04 != 0 ? "Switch"
                    : enabled & 0x20 != 0 ? "Phone" : nil
            case 8 where length >= 6 && value[first] == 5 && value[first + 1] == 1: ip = ipv4(value[(first + 2)..<(first + 6)])
            default: break
            }
            offset = end
        }
        return LanFinding(ip: ip, mac: mac(frame[6..<12]), source: .lldp,
                          about: LanDescription(name: name, kind: kind, os: description))
    }

    private static func cdp(_ frame: [UInt8]) -> LanFinding? {
        var offset = 26, ip: String?, name: String?, software: String?, platform: String?
        while offset + 4 <= frame.count {
            let type = number(frame[offset..<(offset + 2)]), length = number(frame[(offset + 2)..<(offset + 4)])
            guard length >= 4, offset + length <= frame.count else { break }
            let value = frame[(offset + 4)..<(offset + length)]
            switch type {
            case 1: name = text(value)
            case 2:
                let bytes = Array(value)
                if bytes.count >= 13, bytes[4] == 1, bytes[5] == 1, bytes[6] == 0xcc, bytes[8] == 4 { ip = ipv4(bytes[9..<13]) }
            case 5: software = text(value)
            case 6: platform = text(value)
            default: break
            }
            offset += length
        }
        let vendor = platform?.lowercased().contains("cisco") == true ? "Cisco" : platform == "MikroTik" ? platform : nil
        return LanFinding(ip: ip, mac: mac(frame[6..<12]), source: .cdp,
                          about: LanDescription(name: name, vendor: vendor, model: platform == "MikroTik" ? nil : platform,
                                                os: platform == "MikroTik" ? software.map { "RouterOS \($0)" } : software))
    }

    private static func dcp(_ frame: [UInt8]) -> LanFinding? {
        guard frame.count >= 26, frame[14] == 0xfe, frame[15] == 0xff, frame[16] == 5, frame[17] == 1 else { return nil }
        let end = min(frame.count, 26 + number(frame[24..<26]))
        var offset = 26, ip: String?, name: String?, station: String?, role: String?
        while offset + 4 <= end {
            let option = frame[offset], sub = frame[offset + 1], length = number(frame[(offset + 2)..<(offset + 4)])
            guard length >= 2, offset + 4 + length <= end else { break }
            let value = frame[(offset + 6)..<(offset + 4 + length)]
            switch (option, sub) {
            case (1, 2) where value.count >= 4: ip = ipv4(value.prefix(4))
            case (2, 1): station = text(value)
            case (2, 2): name = text(value)
            case (2, 4) where !value.isEmpty: role = value[value.startIndex] & 0x02 != 0 ? "IO controller" : "IO device"
            default: break
            }
            offset += 4 + length + (length & 1)
        }
        return LanFinding(ip: ip == "0.0.0.0" ? nil : ip, mac: mac(frame[6..<12]), source: .dcp,
                          about: LanDescription(name: name, kind: role.map { "PROFINET \($0)" } ?? "PROFINET", model: station))
    }
}
