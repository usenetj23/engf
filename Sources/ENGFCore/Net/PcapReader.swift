import Foundation

public enum PcapReader {

    public struct FlowStat: Sendable, Hashable {
        public let src: String
        public let dst: String
        public let srcPort: UInt16
        public let dstPort: UInt16
        public let transport: String
        public let packets: Int
        public let bytes: Int

        public init(src: String, dst: String, srcPort: UInt16, dstPort: UInt16,
                    transport: String, packets: Int, bytes: Int) {
            self.src = src; self.dst = dst; self.srcPort = srcPort; self.dstPort = dstPort
            self.transport = transport; self.packets = packets; self.bytes = bytes
        }
    }

    public struct CaptureSummary: Sendable, Hashable {
        public let packetCount: Int
        public let droppedOrTruncated: Int
        public let firstSeen: Date?
        public let lastSeen: Date?
        public let flows: [FlowStat]
        public let asciiStrings: [String]
        public let truncated: Bool

        public init(packetCount: Int, droppedOrTruncated: Int, firstSeen: Date?, lastSeen: Date?,
                    flows: [FlowStat], asciiStrings: [String], truncated: Bool) {
            self.packetCount = packetCount; self.droppedOrTruncated = droppedOrTruncated
            self.firstSeen = firstSeen; self.lastSeen = lastSeen
            self.flows = flows; self.asciiStrings = asciiStrings; self.truncated = truncated
        }

        public var isEmpty: Bool { packetCount == 0 && flows.isEmpty }
    }


    public static let globalHeaderSize = 24
    public static let recordHeaderSize = 16
    public static let minStringRun = 6
    public static let maxStringLength = 120
    public static let maxPacketCount = 100_000

    static let rawIPLinkTypes: Set<UInt32> = [101, 12, 14, 228, 229]
    static let ethernetLinkType: UInt32 = 1
    static let nullLinkTypes: Set<UInt32> = [0, 108]

    static func isInterpretable(_ linkType: UInt32) -> Bool {
        rawIPLinkTypes.contains(linkType) || linkType == ethernetLinkType || nullLinkTypes.contains(linkType)
    }


    public static func summarize(_ data: Data, maxStrings: Int = 60, maxFlows: Int = 20) -> CaptureSummary {
        let bytes = [UInt8](data)
        switch header(of: bytes) {
        case .pcapng:
            return walkPcapng(bytes, maxStrings: max(0, maxStrings), maxFlows: max(0, maxFlows))
        case .unreadable:
            return CaptureSummary(packetCount: 0, droppedOrTruncated: 0, firstSeen: nil, lastSeen: nil,
                                  flows: [], asciiStrings: [], truncated: true)
        case let .pcap(bigEndian, nanoseconds, linkType):
            return walk(bytes, bigEndian: bigEndian, nanoseconds: nanoseconds, linkType: linkType,
                        maxStrings: max(0, maxStrings), maxFlows: max(0, maxFlows))
        }
    }


    public static func digestText(_ summary: CaptureSummary, limit: Int = 4000, includingText: Bool = true) -> String {
        var lines: [String] = []

        var headline = "\(Formatting.count(summary.packetCount)) packet\(summary.packetCount == 1 ? "" : "s")"
        if let first = summary.firstSeen, let last = summary.lastSeen {
            headline += ", span \(spanText(from: first, to: last)) (\(stamp(first)) → \(stamp(last)))"
        } else {
            headline += ", no timestamps"
        }
        if summary.truncated { headline += " [file not read to the end]" }
        if summary.droppedOrTruncated > 0 {
            headline += " [\(Formatting.count(summary.droppedOrTruncated)) snaplen-truncated records]"
        }
        lines.append(headline)

        for flow in summary.flows {
            lines.append("\(flow.src):\(flow.srcPort) -> \(flow.dst):\(flow.dstPort) \(flow.transport) "
                + "\(flow.packets) pkt / \(Formatting.bytes(UInt64(max(0, flow.bytes))))")
        }
        if includingText, !summary.asciiStrings.isEmpty {
            lines.append("Payload strings:")
            for string in summary.asciiStrings { lines.append("  \"\(string)\"") }
        }
        if summary.flows.isEmpty && summary.asciiStrings.isEmpty {
            lines.append(summary.isEmpty
                ? "Nothing readable: unsupported format, or the file ended before a complete record."
                : "No interpretable flows or payloads.")
        }

        var out = ""
        for line in lines {
            let candidate = out.isEmpty ? line : out + "\n" + line
            if candidate.count > limit {
                if out.isEmpty { return String(line.prefix(max(0, limit))) }
                let marker = "\n…(digest cut at \(limit) characters)"
                let joined = out + marker
                return joined.count <= limit ? joined : String(candidate.prefix(max(0, limit)))
            }
            out = candidate
        }
        return out
    }


    private enum FileKind {
        case pcap(bigEndian: Bool, nanoseconds: Bool, linkType: UInt32)
        case pcapng
        case unreadable
    }

    private static func header(of bytes: [UInt8]) -> FileKind {
        guard bytes.count >= globalHeaderSize else { return .unreadable }
        let bigEndian: Bool
        let nanoseconds: Bool
        switch u32BE(bytes, 0) {
        case 0xa1b2_c3d4: bigEndian = true;  nanoseconds = false
        case 0xd4c3_b2a1: bigEndian = false; nanoseconds = false
        case 0xa1b2_3c4d: bigEndian = true;  nanoseconds = true
        case 0x4d3c_b2a1: bigEndian = false; nanoseconds = true
        case 0x0a0d_0d0a, 0x1a2b_3c4d, 0x4d3c_2b1a: return .pcapng
        default: return .unreadable
        }
        return .pcap(bigEndian: bigEndian, nanoseconds: nanoseconds, linkType: u32File(bytes, 20, bigEndian))
    }


    private static func walk(_ bytes: [UInt8], bigEndian: Bool, nanoseconds: Bool, linkType: UInt32,
                             maxStrings: Int, maxFlows: Int) -> CaptureSummary {
        let interpretable = isInterpretable(linkType)
        var offset = globalHeaderSize
        var packetCount = 0, snaplenTruncated = 0
        var firstStamp: Date?, lastStamp: Date?
        var indexOfFlow: [FlowKey: Int] = [:]
        var tallies: [(key: FlowKey, packets: Int, bytes: Int)] = []
        var strings: [String] = []
        var seenStrings: Set<String> = []
        var truncated = !interpretable
        let subSecondScale: Double = nanoseconds ? 1_000_000_000 : 1_000_000

        while offset + recordHeaderSize <= bytes.count {
            let seconds = Double(u32File(bytes, offset, bigEndian))
            let subSecond = Double(u32File(bytes, offset + 4, bigEndian))
            let included = Int(u32File(bytes, offset + 8, bigEndian))
            let original = Int(u32File(bytes, offset + 12, bigEndian))
            let bodyStart = offset + recordHeaderSize
            guard bodyStart + included <= bytes.count else { truncated = true; break }

            packetCount += 1
            if included < original { snaplenTruncated += 1 }
            let moment = Date(timeIntervalSince1970: seconds + subSecond / subSecondScale)
            firstStamp = min(firstStamp ?? moment, moment)
            lastStamp = max(lastStamp ?? moment, moment)

            if interpretable, let packet = network(bytes, start: bodyStart, end: bodyStart + included,
                                                   linkType: linkType) {
                if let src = packet.srcIP, let dst = packet.dstIP {
                    let key = FlowKey(src: src, dst: dst, srcPort: packet.srcPort,
                                      dstPort: packet.dstPort, transport: packet.transport)
                    let index: Int
                    if let known = indexOfFlow[key] {
                        index = known
                    } else {
                        index = tallies.count
                        indexOfFlow[key] = index
                        tallies.append((key, 0, 0))
                    }
                    tallies[index].packets += 1
                    tallies[index].bytes += max(included, original)
                }
                if strings.count < maxStrings {
                    asciiRuns(packet.payload, into: &strings, seen: &seenStrings, limit: maxStrings)
                }
            }

            offset = bodyStart + included
            if packetCount >= maxPacketCount { truncated = true; break }
        }
        if offset != bytes.count { truncated = true }

        let flows = tallies.map { tally in
            FlowStat(src: tally.key.src, dst: tally.key.dst, srcPort: tally.key.srcPort,
                     dstPort: tally.key.dstPort, transport: tally.key.transport,
                     packets: tally.packets, bytes: tally.bytes)
        }
        .sorted { lhs, rhs in
            if lhs.packets != rhs.packets { return lhs.packets > rhs.packets }
            if lhs.bytes != rhs.bytes { return lhs.bytes > rhs.bytes }
            if lhs.src != rhs.src { return lhs.src < rhs.src }
            if lhs.dst != rhs.dst { return lhs.dst < rhs.dst }
            if lhs.srcPort != rhs.srcPort { return lhs.srcPort < rhs.srcPort }
            if lhs.dstPort != rhs.dstPort { return lhs.dstPort < rhs.dstPort }
            return lhs.transport < rhs.transport
        }

        return CaptureSummary(packetCount: packetCount, droppedOrTruncated: snaplenTruncated,
                              firstSeen: firstStamp, lastSeen: lastStamp,
                              flows: Array(flows.prefix(maxFlows)),
                              asciiStrings: Array(strings.prefix(maxStrings)), truncated: truncated)
    }


    private struct PcapngLink {
        var linkType: UInt32
        var scale: Double
    }

    private static func walkPcapng(_ bytes: [UInt8], maxStrings: Int, maxFlows: Int) -> CaptureSummary {
        var packetCount = 0, snaplenTruncated = 0
        var firstStamp: Date?, lastStamp: Date?
        var indexOfFlow: [FlowKey: Int] = [:]
        var tallies: [(key: FlowKey, packets: Int, bytes: Int)] = []
        var strings: [String] = []
        var seenStrings: Set<String> = []
        var truncated = false
        var partial = false
        var bigEndian = false
        var links: [PcapngLink] = []
        var offset = 0

        func word(_ delta: Int) -> UInt32 { u32File(bytes, offset + delta, bigEndian) }

        func consume(_ link: PcapngLink, _ bodyStart: Int, _ included: Int, _ original: Int) {
            let interpretable = isInterpretable(link.linkType)
            if !interpretable { partial = true }
            guard interpretable,
                  let packet = network(bytes, start: bodyStart, end: bodyStart + included,
                                       linkType: link.linkType) else { return }
            if let src = packet.srcIP, let dst = packet.dstIP {
                let key = FlowKey(src: src, dst: dst, srcPort: packet.srcPort,
                                  dstPort: packet.dstPort, transport: packet.transport)
                let index: Int
                if let known = indexOfFlow[key] {
                    index = known
                } else {
                    index = tallies.count
                    indexOfFlow[key] = index
                    tallies.append((key, 0, 0))
                }
                tallies[index].packets += 1
                tallies[index].bytes += max(included, original)
            }
            if strings.count < maxStrings {
                asciiRuns(packet.payload, into: &strings, seen: &seenStrings, limit: maxStrings)
            }
        }

        while offset + 12 <= bytes.count {
            let isSectionHeader = u32BE(bytes, offset) == 0x0a0d_0d0a
            if isSectionHeader {
                switch u32BE(bytes, offset + 8) {
                case 0x1a2b_3c4d: bigEndian = true
                case 0x4d3c_2b1a: bigEndian = false
                default:
                    truncated = true
                }
                links = []
                if truncated { break }
            }
            let type = word(0)
            let total = Int(word(4))
            guard total >= 12, offset + total <= bytes.count else { truncated = true; break }

            switch type {
            case 0x0000_0001:
                let linkType = UInt32(u16File(bytes, offset + 8, bigEndian))
                var scale = 1e-6
                var option = offset + 16
                while option + 4 <= offset + total - 4 {
                    let code = Int(u16File(bytes, option, bigEndian))
                    let length = Int(u16File(bytes, option + 2, bigEndian))
                    guard option + 4 + length <= offset + total - 4 else { truncated = true; break }
                    if code == 9, length >= 1 {
                        let raw = Int(bytes[option + 4])
                        scale = raw & 0x80 != 0
                            ? pow(2, -Double(raw & 0x7f))
                            : pow(10, -Double(raw))
                    }
                    option += 4 + ((length + 3) / 4) * 4
                }
                links.append(PcapngLink(linkType: linkType, scale: scale))
            case 0x0000_0006, 0x0000_0003:
                let enhanced = type == 0x0000_0006
                let dataOffset = enhanced ? 28 : 12
                guard total >= dataOffset + 4 else { truncated = true; break }
                let interfaceID = enhanced ? Int(word(8)) : 0
                guard interfaceID < links.count else { truncated = true; break }
                let original = Int(enhanced ? word(24) : word(8))
                let included = enhanced ? Int(word(20)) : min(original, total - dataOffset - 4)
                guard offset + dataOffset + included <= offset + total - 4 else { truncated = true; break }
                packetCount += 1
                if included < original { snaplenTruncated += 1 }
                if enhanced {
                    let ticks = Double((UInt64(word(12)) << 32) | UInt64(word(16)))
                    let moment = Date(timeIntervalSince1970: ticks * links[interfaceID].scale)
                    firstStamp = min(firstStamp ?? moment, moment)
                    lastStamp = max(lastStamp ?? moment, moment)
                }
                consume(links[interfaceID], offset + dataOffset, included, original)
                if packetCount >= maxPacketCount { truncated = true }
            default:
                break
            }
            offset += total
            if truncated { break }
        }
        if offset != bytes.count { truncated = true }
        if partial { truncated = true }

        let flows = tallies.map { tally in
            FlowStat(src: tally.key.src, dst: tally.key.dst, srcPort: tally.key.srcPort,
                     dstPort: tally.key.dstPort, transport: tally.key.transport,
                     packets: tally.packets, bytes: tally.bytes)
        }
        .sorted { lhs, rhs in
            if lhs.packets != rhs.packets { return lhs.packets > rhs.packets }
            if lhs.bytes != rhs.bytes { return lhs.bytes > rhs.bytes }
            if lhs.src != rhs.src { return lhs.src < rhs.src }
            if lhs.dst != rhs.dst { return lhs.dst < rhs.dst }
            if lhs.srcPort != rhs.srcPort { return lhs.srcPort < rhs.srcPort }
            if lhs.dstPort != rhs.dstPort { return lhs.dstPort < rhs.dstPort }
            return lhs.transport < rhs.transport
        }

        return CaptureSummary(packetCount: packetCount, droppedOrTruncated: snaplenTruncated,
                              firstSeen: firstStamp, lastSeen: lastStamp,
                              flows: Array(flows.prefix(maxFlows)),
                              asciiStrings: Array(strings.prefix(maxStrings)), truncated: truncated)
    }

    private struct FlowKey: Hashable {
        let src: String
        let dst: String
        let srcPort: UInt16
        let dstPort: UInt16
        let transport: String
    }


    private struct Packet {
        var srcIP: String?
        var dstIP: String?
        var srcPort: UInt16
        var dstPort: UInt16
        var transport: String
        var payload: ArraySlice<UInt8>
    }

    private static func network(_ bytes: [UInt8], start: Int, end: Int, linkType: UInt32) -> Packet? {
        var ipStart = start
        if linkType == ethernetLinkType {
            guard end >= start + 14 else { return nil }
            ipStart = start + 14
            var etherType = Int(u16BE(bytes, start + 12))
            while etherType == 0x8100 || etherType == 0x88a8 {
                guard ipStart + 4 <= end else { return nil }
                etherType = Int(u16BE(bytes, ipStart + 2))
                ipStart += 4
            }
            if etherType == 0x8847 {
                var bottom = false
                while !bottom {
                    guard ipStart + 4 <= end else { return nil }
                    bottom = bytes[ipStart + 2] & 0x01 != 0
                    ipStart += 4
                }
            }
        } else if nullLinkTypes.contains(linkType) {
            ipStart = start + 4
        }
        guard ipStart < end else { return nil }
        switch bytes[ipStart] >> 4 {
        case 4: return ipv4(bytes, at: ipStart, end: end)
        case 6: return ipv6(bytes, at: ipStart, end: end)
        default: return nil
        }
    }

    private static func ipv4(_ bytes: [UInt8], at i: Int, end: Int) -> Packet {
        let headerLength = Int(bytes[i] & 0x0f) * 4
        guard headerLength >= 20, i + headerLength <= end else {
            return addressOnly(srcIP: nil, dstIP: nil, transport: "IP")
        }
        let totalLength = Int(u16BE(bytes, i + 2))
        let outerEnd = totalLength >= headerLength ? min(end, i + totalLength) : end
        let nextProtocol = Int(bytes[i + 9])
        let src = addressString(bytes, i + 12, 4)
        let dst = addressString(bytes, i + 16, 4)
        if Int(u16BE(bytes, i + 6)) & 0x1fff != 0 {
            return addressOnly(srcIP: src, dstIP: dst, transport: "IP")
        }
        return transport(bytes, at: i + headerLength, end: outerEnd, proto: nextProtocol, srcIP: src, dstIP: dst)
    }

    private static func ipv6(_ bytes: [UInt8], at i: Int, end: Int) -> Packet {
        guard i + 40 <= end else { return addressOnly(srcIP: nil, dstIP: nil, transport: "IPv6") }
        let src = addressString(bytes, i + 8, 16)
        let dst = addressString(bytes, i + 24, 16)
        let payloadLength = Int(u16BE(bytes, i + 4))
        var next = Int(bytes[i + 6])
        var p = i + 40
        let outerEnd = payloadLength > 0 ? min(end, i + 40 + payloadLength) : end

        while true {
            switch next {
            case 0, 43, 60:
                guard p + 2 <= outerEnd else { return addressOnly(srcIP: src, dstIP: dst, transport: "IPv6") }
                let length = (Int(bytes[p + 1]) + 1) * 4
                next = Int(bytes[p])
                p += length
            case 51:
                guard p + 2 <= outerEnd else { return addressOnly(srcIP: src, dstIP: dst, transport: "IPv6") }
                let length = (Int(bytes[p + 1]) + 2) * 4
                next = Int(bytes[p])
                p += length
            case 44:
                guard p + 8 <= outerEnd else { return addressOnly(srcIP: src, dstIP: dst, transport: "IPv6") }
                if Int(u16BE(bytes, p + 2)) & 0xfff8 != 0 {
                    return addressOnly(srcIP: src, dstIP: dst, transport: "IPv6")
                }
                next = Int(bytes[p])
                p += 8
            case 50:
                return addressOnly(srcIP: src, dstIP: dst, transport: "ESP")
            default:
                return transport(bytes, at: p, end: outerEnd, proto: next, srcIP: src, dstIP: dst)
            }
            if p > outerEnd { return addressOnly(srcIP: src, dstIP: dst, transport: "IPv6") }
        }
    }

    private static func addressOnly(srcIP: String?, dstIP: String?, transport: String) -> Packet {
        Packet(srcIP: srcIP, dstIP: dstIP, srcPort: 0, dstPort: 0, transport: transport, payload: emptyPayload())
    }

    private static func transport(_ bytes: [UInt8], at p: Int, end: Int, proto: Int,
                                  srcIP: String, dstIP: String) -> Packet {
        guard p < end else {
            return Packet(srcIP: srcIP, dstIP: dstIP, srcPort: 0, dstPort: 0,
                          transport: transportName(proto), payload: emptyPayload())
        }
        switch proto {
        case 6:
            guard p + 4 <= end else { return addressOnly(srcIP: srcIP, dstIP: dstIP, transport: "TCP") }
            let ports = (u16BE(bytes, p), u16BE(bytes, p + 2))
            let offset = p + 12 < end ? max(Int(bytes[p + 12] >> 4) * 4, 20) : 20
            let payloadStart = min(p + offset, end)
            return Packet(srcIP: srcIP, dstIP: dstIP, srcPort: ports.0, dstPort: ports.1, transport: "TCP",
                          payload: bytes[payloadStart ..< end])
        case 17:
            guard p + 4 <= end else { return addressOnly(srcIP: srcIP, dstIP: dstIP, transport: "UDP") }
            let ports = (u16BE(bytes, p), u16BE(bytes, p + 2))
            var payloadEnd = end
            if p + 6 <= end {
                let declared = Int(u16BE(bytes, p + 4))
                if declared >= 8 { payloadEnd = min(end, p + declared) }
            }
            let payloadStart = min(p + 8, end)
            return Packet(srcIP: srcIP, dstIP: dstIP, srcPort: ports.0, dstPort: ports.1, transport: "UDP",
                          payload: bytes[payloadStart ..< max(payloadStart, payloadEnd)])
        case 1, 58:
            let payloadStart = min(p + 8, end)
            return Packet(srcIP: srcIP, dstIP: dstIP, srcPort: 0, dstPort: 0, transport: "ICMP",
                          payload: bytes[payloadStart ..< end])
        default:
            return Packet(srcIP: srcIP, dstIP: dstIP, srcPort: 0, dstPort: 0,
                          transport: transportName(proto), payload: bytes[p ..< end])
        }
    }

    private static func transportName(_ proto: Int) -> String {
        switch proto {
        case 6: return "TCP"
        case 17: return "UDP"
        case 1, 58: return "ICMP"
        case 2: return "IGMP"
        case 50: return "ESP"
        default: return "proto \(proto)"
        }
    }


    private static func asciiRuns(_ payload: ArraySlice<UInt8>, into out: inout [String],
                                  seen: inout Set<String>, limit: Int) {
        guard out.count < limit else { return }
        var index = payload.startIndex
        while index < payload.endIndex {
            guard (0x20 ... 0x7e).contains(payload[index]) else { index += 1; continue }
            let runStart = index
            while index < payload.endIndex, (0x20 ... 0x7e).contains(payload[index]) { index += 1 }
            let length = index - runStart
            guard length >= minStringRun else { continue }
            let run = String(decoding: payload[runStart ..< (runStart + min(length, maxStringLength))],
                             as: UTF8.self)
            if seen.insert(run).inserted { out.append(run) }
            if out.count >= limit { return }
        }
    }


    private static func u16BE(_ bytes: [UInt8], _ i: Int) -> UInt16 {
        (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
    }

    private static func u32BE(_ bytes: [UInt8], _ i: Int) -> UInt32 {
        (UInt32(bytes[i]) << 24) | (UInt32(bytes[i + 1]) << 16) | (UInt32(bytes[i + 2]) << 8) | UInt32(bytes[i + 3])
    }

    private static func u32File(_ bytes: [UInt8], _ i: Int, _ bigEndian: Bool) -> UInt32 {
        let value = u32BE(bytes, i)
        return bigEndian ? value
            : (value & 0xff) << 24 | ((value >> 8) & 0xff) << 16 | ((value >> 16) & 0xff) << 8 | ((value >> 24) & 0xff)
    }

    private static func u16File(_ bytes: [UInt8], _ i: Int, _ bigEndian: Bool) -> UInt16 {
        let low = UInt16(bytes[i]), high = UInt16(bytes[i + 1])
        return bigEndian ? (low << 8) | high : (high << 8) | low
    }

    private static func addressString(_ bytes: [UInt8], _ i: Int, _ length: Int) -> String {
        if length == 4 { return bytes[i ..< (i + 4)].map(String.init).joined(separator: ".") }
        var groups: [String] = []
        var g = i
        while g < i + 16 { groups.append(String(format: "%x", Int(u16BE(bytes, g)))); g += 2 }
        return compressIPv6(groups)
    }

    private static func compressIPv6(_ groups: [String]) -> String {
        var bestStart = -1, bestLength = 0, start = -1
        for (index, group) in groups.enumerated() {
            if group == "0" {
                if start < 0 { start = index }
                if index - start + 1 > bestLength { bestLength = index - start + 1; bestStart = start }
            } else {
                start = -1
            }
        }
        guard bestLength >= 2 else { return groups.joined(separator: ":") }
        let head = groups.prefix(bestStart).joined(separator: ":")
        let tail = groups.suffix(groups.count - bestStart - bestLength).joined(separator: ":")
        return "\(head)::\(tail)"
    }

    private static func stamp(_ date: Date) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .current
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        func field(_ value: Int?, _ width: Int = 2) -> String {
            let text = String(max(0, value ?? 0))
            return text.count >= width ? text : String(repeating: "0", count: width - text.count) + text
        }
        return "\(field(parts.year, 4))-\(field(parts.month))-\(field(parts.day))"
            + "T\(field(parts.hour)):\(field(parts.minute)):\(field(parts.second))Z"
    }

    private static func spanText(from first: Date, to last: Date) -> String {
        let seconds = max(0, last.timeIntervalSince(first))
        if seconds < 1 { return String(format: "%.3f s", seconds) }
        if seconds < 60 { return "\(Int(seconds.rounded())) s" }
        if seconds < 3_600 { return "\(Int(seconds / 60)) min" }
        if seconds < 86_400 { return String(format: "%.1f h", seconds / 3_600) }
        return String(format: "%.1f d", seconds / 86_400)
    }

    private static func emptyPayload() -> ArraySlice<UInt8> { [UInt8]()[0 ..< 0] }
}
