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

    public static let maxStringLength = 120


    public static func summarize(_ data: Data, maxStrings: Int = 60, maxFlows: Int = 20) -> CaptureSummary {
        var block = PcapCore.summary(data, texts: maxStrings, flows: maxFlows)
        let packets = block.count(), cut = block.count()
        let span = block.optional { ($0.time(), $0.time()) }
        let truncated = block.flag()
        let flows = block.list {
            let src = $0.text(), dst = $0.text(), srcPort = $0.number(UInt16.self), dstPort = $0.number(UInt16.self)
            return FlowStat(src: src, dst: dst, srcPort: srcPort, dstPort: dstPort, transport: $0.text(), packets: $0.count(), bytes: $0.count())
        }
        return CaptureSummary(packetCount: packets, droppedOrTruncated: cut, firstSeen: span?.0, lastSeen: span?.1,
                              flows: flows, asciiStrings: block.list { $0.text() }, truncated: truncated)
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
        if seconds < 1 { return Formatting.decimal(seconds, digits: 3) + " s" }
        if seconds < 60 { return "\(Int(seconds.rounded())) s" }
        if seconds < 3_600 { return "\(Int(seconds / 60)) min" }
        if seconds < 86_400 { return Formatting.decimal(seconds / 3_600, digits: 1) + " h" }
        return Formatting.decimal(seconds / 86_400, digits: 1) + " d"
    }
}
