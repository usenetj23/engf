import Foundation
import CryptoKit

public struct FindingEvidence: Sendable, Codable, Hashable, Identifiable {
    public static let maximumBytes = 2048

    public var id: String
    public var findingID: String
    public var at: Date
    public var process: String
    public var host: String
    public var remoteIP: String
    public var remotePort: UInt16
    public var transport: String
    public var rules: [String]
    public var outbound: Data
    public var inbound: Data

    public init(id: String, findingID: String, at: Date, process: String, host: String, remoteIP: String, remotePort: UInt16,
                transport: String, rules: [String], outbound: Data, inbound: Data) {
        self.id = id; self.findingID = findingID; self.at = at; self.process = process; self.host = host
        self.remoteIP = remoteIP; self.remotePort = remotePort; self.transport = transport
        self.rules = Array(rules.prefix(InspectionReport.maximumHits))
        self.outbound = Data(outbound.prefix(Self.maximumBytes))
        self.inbound = Data(inbound.prefix(Self.maximumBytes))
    }

    public static func hexDump(_ data: Data) -> String {
        var lines: [String] = []
        let bytes = [UInt8](data)
        for start in stride(from: 0, to: bytes.count, by: 16) {
            let row = bytes[start ..< min(start + 16, bytes.count)]
            let hex = row.map { String(format: "%02x", $0) }.joined(separator: " ")
            let text = String(row.map { (0x20 ... 0x7E).contains($0) ? Character(UnicodeScalar($0)) : "." })
            lines.append(String(format: "%04x  ", start) + hex.padding(toLength: 47, withPad: " ", startingAt: 0) + "  " + text)
        }
        return lines.joined(separator: "\n")
    }

    public var exportText: String {
        var out = "eNGF evidence\n"
        out += "Time: \(ISO8601DateFormatter().string(from: at))\n"
        out += "Program: \(process)\n"
        out += "Remote: \(host) (\(remoteIP)) port \(remotePort), \(transport)\n"
        out += "Rules: \(rules.joined(separator: "; "))\n\n"
        out += "Sent (\(outbound.count) bytes)\n\(Self.hexDump(outbound))\n\n"
        out += "Received (\(inbound.count) bytes)\n\(Self.hexDump(inbound))\n"
        return out
    }
}

public enum EvidencePolicy {
    public static let defaultRetentionDays = 7
    public static let retentionDays = 1 ... 30
    public static let maximumTotalBytes = 20 * 1024 * 1024

    public static func clampedDays(_ days: Int) -> Int { min(max(days, retentionDays.lowerBound), retentionDays.upperBound) }

    public struct Entry: Sendable, Equatable {
        public var id: String
        public var at: Date
        public var size: Int
        public init(id: String, at: Date, size: Int) { self.id = id; self.at = at; self.size = size }
    }

    public static func expired(_ entries: [Entry], now: Date, days: Int, maximumBytes: Int = maximumTotalBytes) -> [String] {
        let cutoff = now.addingTimeInterval(-Double(clampedDays(days)) * 86_400)
        var removed = entries.filter { $0.at < cutoff }.map(\.id)
        var kept = entries.filter { $0.at >= cutoff }.sorted { $0.at < $1.at }
        var total = kept.reduce(0) { $0 + $1.size }
        while total > maximumBytes, let oldest = kept.first {
            removed.append(oldest.id); total -= oldest.size; kept.removeFirst()
        }
        return removed
    }
}

public enum EvidenceVault {
    public static func seal(_ evidence: FindingEvidence, with key: SymmetricKey) -> Data? {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        guard let json = try? encoder.encode(evidence) else { return nil }
        return AtRestVault.seal(json, with: key)
    }

    public static func open(_ stored: Data, with key: SymmetricKey?) -> FindingEvidence? {
        guard case .decrypted(let json) = AtRestVault.open(stored, with: key) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try? decoder.decode(FindingEvidence.self, from: json)
    }
}
