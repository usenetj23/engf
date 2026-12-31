import Foundation

public enum PacketDecoder {
    public struct Field: Sendable, Hashable {
        public var label: String
        public var value: String
    }

    public struct Layer: Sendable, Hashable, Identifiable {
        public var name: String
        public var fields: [Field]
        public var id: String { name }
    }

    public static func layers(of frame: [UInt8], linkType: UInt32) -> [Layer] {
        var block = PcapCore.layers(frame, link: linkType)
        return block.list { block in
            let number = Int(block.number(UInt8.self)), name = names.indices.contains(number) ? names[number] : ""
            return Layer(name: name, fields: block.list { field(&$0, of: name) })
        }
    }

    private static let names = ["Ethernet", "Internet Protocol v4", "Internet Protocol v6", "Transmission Control Protocol", "User Datagram Protocol",
                                "ICMP", "ICMPv6", "Domain Name System", "Transport Layer Security", "Hypertext Transfer Protocol"]

    private static func field(_ block: inout PcapBlock, of layer: String) -> Field {
        let label = block.number(UInt8.self), value = block.text()
        return switch label {
        case 0: Field(label: tr("Source"), value: value)
        case 1: Field(label: tr("Destination"), value: value)
        case 2: Field(label: tr("Type"), value: value)
        case 3: Field(label: tr("Header length"), value: tr("\(Int(value) ?? 0) bytes"))
        case 4: Field(label: tr("Total length"), value: value)
        case 5: Field(label: "TTL", value: value)
        case 6: Field(label: tr("Protocol"), value: value)
        case 7: Field(label: tr("Payload length"), value: value)
        case 8: Field(label: tr("Hop limit"), value: value)
        case 9: Field(label: tr("Next header"), value: value)
        case 10: Field(label: tr("Source port"), value: value)
        case 11: Field(label: tr("Destination port"), value: value)
        case 12: Field(label: tr("Sequence"), value: value)
        case 13: Field(label: tr("Acknowledgment"), value: value)
        case 14: Field(label: tr("Flags"), value: value)
        case 15: Field(label: tr("Window"), value: value)
        case 16: Field(label: tr("Length"), value: value)
        case 17: Field(label: tr("Type"), value: shown(icmpName(UInt8(value) ?? 0, layer)))
        case 18: Field(label: tr("Code"), value: value)
        case 19: Field(label: tr("Response for"), value: value)
        case 20: Field(label: tr("Address"), value: value)
        case 21: Field(label: tr("Query"), value: value)
        case 22: Field(label: tr("Message"), value: value)
        case 23: Field(label: tr("Version"), value: value)
        case 24: Field(label: tr("Server name"), value: value)
        case 25: Field(label: "ALPN", value: value)
        case 26: Field(label: tr("Cipher suites"), value: value)
        case 27: Field(label: "JA3", value: TlsFingerprint.md5Hex(value))
        case 28: Field(label: tr("Record"), value: tr("Encrypted data"))
        case 29: Field(label: tr("Line##text"), value: value)
        default: header(value)
        }
    }

    private static func header(_ value: String) -> Field {
        let end = value.firstIndex(of: "\r\n") ?? value.endIndex
        return Field(label: String(value[..<end]), value: String(value[end...].dropFirst()))
    }

    static func icmpName(_ type: UInt8, _ transport: String) -> String {
        let v6 = transport == "ICMPv6"
        return switch (v6, type) {
        case (false, 8), (true, 128): stored("Echo request")
        case (false, 0), (true, 129): stored("Echo reply")
        case (false, 3), (true, 1): stored("Destination unreachable")
        case (false, 11), (true, 3): stored("Time exceeded")
        case (true, 135): stored("Neighbor solicitation")
        case (true, 136): stored("Neighbor advertisement")
        default: stored("Type \(String(type))")
        }
    }

    public static func hex(_ bytes: [UInt8], maximum: Int = 4096) -> [String] {
        let shown = bytes.prefix(maximum)
        var lines = stride(from: 0, to: shown.count, by: 16).map { offset in
            let row = shown[offset ..< min(offset + 16, shown.count)]
            let hex = row.map { String(format: "%02x", $0) }.joined(separator: " ")
            let text = String(row.map { (32 ..< 127).contains($0) ? Character(UnicodeScalar($0)) : "." })
            return String(format: "%04x  ", offset) + hex.padding(toLength: 47, withPad: " ", startingAt: 0) + "  " + text
        }
        if bytes.count > maximum { lines.append(tr("\(bytes.count - maximum) more bytes")) }
        return lines
    }
}
