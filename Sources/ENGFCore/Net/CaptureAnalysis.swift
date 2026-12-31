import Foundation

public struct CaptureAnalysis: Sendable {
    public static let maximumBytes = 256 * 1_048_576

    public enum Failure: Error, Equatable, Sendable {
        case unreadable
        case tooLarge

        public var message: String {
            switch self {
            case .unreadable: tr("The file could not be read.")
            case .tooLarge: tr("The file is too large to analyze here. Open it in a pcap analyzer.")
            }
        }
    }

    public let summary: PcapReader.CaptureSummary
    public let report: PcapSignalReport

    public let rules: PacketRuleSet?
    public let ruleMatches: [PacketRuleSet.Match]

    public let conversations: CaptureSessions
    public let advice: [CaptureAdvice]
    public let data: Data

    public init(data: Data, rules: PacketRuleSet? = nil) {
        self.data = data
        summary = PcapReader.summarize(data, maxFlows: 200)
        report = PcapSignals.scan(data)
        self.rules = rules
        ruleMatches = rules?.matches(in: data) ?? []
        conversations = CaptureSessions(data: data)
        advice = CaptureAdvice.evaluate(sessions: conversations.sessions, signals: report.signals, matches: ruleMatches)
    }

    public func frame(_ packet: CaptureSession.Packet) -> [UInt8] {
        let start = data.startIndex + packet.frame.lowerBound, end = data.startIndex + packet.frame.upperBound
        return start >= data.startIndex && end <= data.endIndex ? [UInt8](data[start ..< end]) : []
    }

    public static func load(_ url: URL, rulesAt: URL? = nil, builtIn: Set<Int> = []) throws(Failure) -> CaptureAnalysis {
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize
        guard let size else { throw .unreadable }
        guard size <= maximumBytes else { throw .tooLarge }
        guard let data = try? Data(contentsOf: url) else { throw .unreadable }
        let text = [rulesAt.flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? "",
                    PacketRuleCatalog.text(enabled: builtIn)].filter { !$0.isEmpty }.joined(separator: "\n")
        let rules = text.isEmpty ? nil : PacketRuleSet(text: text)
        return CaptureAnalysis(data: data, rules: rules)
    }

    public var signalLines: [String] {
        report.signals.map { signal in
            var line = "\(shown(signal.kind.title)): \(signal.srcIP) → \(signal.dstIP):\(signal.dstPort): \(shown(signal.detail))"
            if let sni = signal.sni { line += ", sni=\(sni)" }
            return line
        }
    }

    public var digest: String { digest(includingText: true) }

    public func digest(includingText: Bool) -> String {
        Localization.inEnglish { englishDigest(includingText: includingText) }
    }

    private func englishDigest(includingText: Bool) -> String {
        var text = PcapReader.digestText(summary, includingText: includingText)
        text += "\n\nPayload signals:\n" + (report.signals.isEmpty ? "None found in this capture." : signalLines.joined(separator: "\n"))
        if !ruleMatches.isEmpty {
            text += "\n\nRule matches:\n" + ruleMatches.map(\.line).joined(separator: "\n")
        }
        if report.truncated { text += "\n(scan capped at \(PcapSignals.maxPacketCount) packets)" }
        return text
    }
}
