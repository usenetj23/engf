import Foundation

public struct PortGroup: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var entries: [String]
    public var machineID: String?

    public init(id: UUID = UUID(), name: String, entries: [String] = [], machineID: String? = nil) {
        self.id = id; self.name = name; self.entries = entries; self.machineID = machineID
    }

    public static let maxEntries = 1_000

    public struct Item: Sendable, Hashable {
        public var low: UInt16
        public var high: UInt16
        public var transport: TransportMatcher

        public var matcher: PortMatcher { low == high ? .single(low) : .range(low, high) }
    }

    public enum EntryKind: String, Sendable, CaseIterable {
        case port = "Port", range = "Range", service = "Service"

        public var title: String {
            switch self { case .port: tr("Port"); case .range: tr("Range"); case .service: tr("Service") }
        }
    }

    public static func items(for entry: String) -> [Item] {
        var transport = TransportMatcher.any
        var spec: String?
        for token in entry.lowercased().split(whereSeparator: { $0 == ":" || $0 == "/" || $0 == " " }).map(String.init) {
            if let t = TransportMatcher(rawValue: token), t == .tcp || t == .udp { transport = t } else if spec == nil { spec = token } else { return [] }
        }
        guard let spec else { return [] }
        if let port = port(spec) { return [Item(low: port, high: port, transport: transport)] }
        let ends = spec.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
        if ends.count == 2, let a = port(ends[0]), let b = port(ends[1]), a <= b {
            return [Item(low: a, high: b, transport: transport)]
        }
        return PortServices.ports(named: spec).map { Item(low: $0, high: $0, transport: transport) }
    }

    private static func port(_ text: String) -> UInt16? {
        guard let n = UInt16(text), n >= 1 else { return nil }
        return n
    }

    public static func kind(of entry: String) -> EntryKind? {
        let found = items(for: entry)
        guard let first = found.first else { return nil }
        let isNumbers = entry.lowercased().allSatisfy { $0.isNumber || "-:/ tcpud".contains($0) }
        if !isNumbers { return .service }
        return first.low == first.high ? .port : .range
    }

    public static func isValid(_ entry: String) -> Bool { !items(for: entry).isEmpty }

    public var items: [Item] { entries.flatMap(Self.items(for:)) }
}
