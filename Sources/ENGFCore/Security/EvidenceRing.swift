import Foundation

public struct HeldFlowBytes: Sendable, Codable, Hashable {
    public var id: String
    public var at: Date
    public var host: String
    public var port: UInt16
    public var outbound: Data
    public var inbound: Data

    public init(id: String, at: Date, host: String, port: UInt16, outbound: Data, inbound: Data) {
        self.id = id; self.at = at; self.host = host; self.port = port
        self.outbound = Data(outbound.prefix(FindingEvidence.maximumBytes))
        self.inbound = Data(inbound.prefix(FindingEvidence.maximumBytes))
    }
}

public struct EvidenceRequest: Sendable, Codable, Hashable {
    public static let maximumIDs = 64
    public static let maximumIDLength = 512

    public var ids: [String]
    public init(ids: [String]) { self.ids = ids }

    public static func validated(_ data: Data) -> [String]? {
        guard data.count <= maximumIDs * (maximumIDLength + 8) + 64,
              let request = FilterIPC.decode(EvidenceRequest.self, from: data) else { return nil }
        let ids = request.ids
        guard !ids.isEmpty, ids.count <= maximumIDs else { return nil }
        for id in ids {
            guard !id.isEmpty, id.utf8.count <= maximumIDLength,
                  !id.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else { return nil }
        }
        var seen = Set<String>()
        return ids.filter { seen.insert($0).inserted }
    }
}

public struct EvidenceReply: Sendable, Codable, Hashable {
    public var found: [HeldFlowBytes]
    public var missing: [String]
    public init(found: [HeldFlowBytes], missing: [String]) { self.found = found; self.missing = missing }
}

public final class EvidenceRing: @unchecked Sendable {
    public static let maximumFlows = FilterLimits.evidenceFlows
    public static let maximumAge: TimeInterval = FilterLimits.evidenceAge
    public static let maximumTotalBytes = FilterLimits.evidenceBytes

    private struct Entry {
        var at: Date
        var host: String
        var port: UInt16
        var outbound: [UInt8] = []
        var inbound: [UInt8] = []
        var size: Int { outbound.count + inbound.count }
    }

    private let lock = NSLock()
    private let maximumFlows: Int
    private let maximumAge: TimeInterval
    private let maximumTotalBytes: Int
    private var entries: [String: Entry] = [:]
    private var order: [String] = []
    private var total = 0
    private var enabled = false

    public init(maximumFlows: Int = EvidenceRing.maximumFlows, maximumAge: TimeInterval = EvidenceRing.maximumAge,
                maximumTotalBytes: Int = EvidenceRing.maximumTotalBytes) {
        self.maximumFlows = min(maximumFlows, Self.maximumFlows)
        self.maximumAge = min(maximumAge, Self.maximumAge)
        self.maximumTotalBytes = min(maximumTotalBytes, Self.maximumTotalBytes)
    }

    public func setEnabled(_ on: Bool) {
        lock.withLock {
            enabled = on
            if !on { entries = [:]; order = []; total = 0 }
        }
    }

    public var count: Int { lock.withLock { entries.count } }
    public var byteCount: Int { lock.withLock { total } }

    public func record(id: String, host: String, port: UInt16, outbound: Bool, offset: Int, bytes: [UInt8], at now: Date = Date()) {
        guard !bytes.isEmpty, offset >= 0, offset < FindingEvidence.maximumBytes else { return }
        lock.withLock {
            guard enabled else { return }
            evict(now: now)
            var entry: Entry
            if let existing = entries[id] {
                entry = existing
                total -= existing.size
            } else {
                entry = Entry(at: now, host: host, port: port)
                order.append(id)
            }
            var held = outbound ? entry.outbound : entry.inbound
            if offset <= held.count {
                held = Array(held.prefix(offset) + bytes.prefix(FindingEvidence.maximumBytes - offset))
                if outbound { entry.outbound = held } else { entry.inbound = held }
            }
            entries[id] = entry
            total += entry.size
            shrink()
        }
    }

    public func take(ids: [String], at now: Date = Date()) -> EvidenceReply {
        lock.withLock {
            evict(now: now)
            var found: [HeldFlowBytes] = []
            var missing: [String] = []
            for id in ids.prefix(EvidenceRequest.maximumIDs) {
                guard let entry = entries[id] else { missing.append(id); continue }
                found.append(HeldFlowBytes(id: id, at: entry.at, host: entry.host, port: entry.port,
                                           outbound: Data(entry.outbound), inbound: Data(entry.inbound)))
                remove(id)
            }
            return EvidenceReply(found: found, missing: missing)
        }
    }

    private func evict(now: Date) {
        while let oldest = order.first, let entry = entries[oldest], now.timeIntervalSince(entry.at) > maximumAge { remove(oldest) }
    }

    private func shrink() {
        while let oldest = order.first, entries.count > maximumFlows || total > maximumTotalBytes { remove(oldest) }
    }

    private func remove(_ id: String) {
        if let entry = entries.removeValue(forKey: id) { total -= entry.size }
        if let index = order.firstIndex(of: id) { order.remove(at: index) }
    }
}

public enum EvidenceGap: String, Sendable, Codable {
    case noRecentFlow
    case notHeld
    case filterSilent
    case noKey

    public var text: String {
        switch self {
        case .noRecentFlow: tr("No evidence: no recent connection to look at")
        case .notHeld: tr("No evidence: the filter no longer held the first bytes")
        case .filterSilent: tr("No evidence: the filter did not answer")
        case .noKey: tr("No evidence: the encryption key is not available")
        }
    }
}

public enum LateEvidence {
    public static func candidateIDs(for alert: SecurityAlert, connections: some Collection<Connection>, now: Date) -> [String] {
        let cutoff = now.addingTimeInterval(-EvidenceRing.maximumAge)
        let programs = Set(alert.appNames)
        let matches = connections.filter { c in
            c.lastSeen >= cutoff && programs.contains(c.app.name) && c.verdict.action != .deny
                && (c.endpoint.displayHost == alert.entity || c.endpoint.ip == alert.entity || programs.contains(alert.entity))
        }
        var seen = Set<String>()
        return matches.sorted { $0.lastSeen > $1.lastSeen }.map(\.id).filter { seen.insert($0).inserted }
            .prefix(EvidenceRequest.maximumIDs).map { $0 }
    }
}
