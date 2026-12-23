import ENGFRust
import Foundation

public final class LogIndex: @unchecked Sendable {
    public enum Order: Sendable, Hashable, CaseIterable {
        case time, action, application, host, port, direction, reason, route, address, transport, interface, country
        case localPort, pid, bundleID, signature, path

        fileprivate var column: UInt32 {
            switch self {
            case .time: UInt32.max
            case .application: 1
            case .action: 2
            case .host: 3
            case .address: 4
            case .transport: 5
            case .direction: 6
            case .interface: 7
            case .country: 8
            case .reason: 9
            case .bundleID: 11
            case .path: 12
            case .signature: 13
            case .route: 16
            case .port: 19
            case .localPort: 20
            case .pid: 21
            }
        }
    }

    public struct Selection: Sendable, Equatable {
        public var ids: [Int64] = []
        public init(ids: [Int64] = []) { self.ids = ids }
    }

    static let textCount = 19
    static var rustTextCount: Int { engf_log_text_count() }
    private static let entryRoom = 2_048

    private let log = engf_log_new()
    private let lock = NSLock()

    public init() {}
    deinit { engf_log_free(log) }

    public var count: Int { lock.withLock { engf_log_count(log) } }

    public func select(_ query: LogQuery, since: Date = .distantPast, until: Date = .distantFuture, order: Order = .time, ascending: Bool = false) -> Selection {
        var bytes: [UInt8] = []
        func put(_ text: String) -> Range<Int> {
            let start = bytes.count
            bytes.append(contentsOf: text.utf8)
            return start..<bytes.count
        }
        let search = ConnectionQuery.parse(query.text).logBytes()
        let searched = bytes.count..<bytes.count + search.count
        bytes += search
        var wanted = query.criteria.map { (Self.column(of: $0.field), put($0.value)) }
        if let action = query.action { wanted.append((Order.action.column, put(action.rawValue))) }
        let reasons = query.droppedByInspection ? InspectionReport.dropReasonPrefixes.map(put) : []

        return bytes.withUnsafeBufferPointer { bytes in
            func text(_ range: Range<Int>) -> EngfText { EngfText(bytes: bytes.baseAddress.map { $0 + range.lowerBound }, length: range.count) }
            return wanted.map { EngfLogWanted(column: $0.0, value: text($0.1)) }.withUnsafeBufferPointer { wanted in
                reasons.map(text).withUnsafeBufferPointer { reasons in
                    var request = EngfLogQuery(since: since.timeIntervalSince1970, until: until.timeIntervalSince1970, search: text(searched),
                                               wanted: wanted.baseAddress, wanted_count: wanted.count, reasons: reasons.baseAddress, reason_count: reasons.count,
                                               sort: order.column, ascending: ascending, routed: query.routed)
                    return lock.withLock {
                        let capacity = engf_log_count(log)
                        return Selection(ids: [Int64](unsafeUninitializedCapacity: capacity) { buffer, filled in
                            filled = min(capacity, engf_log_select(log, &request, buffer.baseAddress, capacity))
                        })
                    }
                }
            }
        }
    }

    private static func column(of field: LogField) -> UInt32 {
        switch field {
        case .application: Order.application.column
        case .host: Order.host.column
        case .address: Order.address.column
        case .port: Order.port.column
        case .transport: Order.transport.column
        case .direction: Order.direction.column
        case .country: Order.country.column
        case .interface: Order.interface.column
        case .reason: Order.reason.column
        }
    }

    public func entry(_ id: Int64) -> LogEntry? {
        var numbers = EngfLogNumbers(), lengths = [UInt32](repeating: 0, count: Self.textCount)
        func read(_ room: Int) -> (needed: Int, bytes: [UInt8]) {
            var needed = 0
            let bytes = [UInt8](unsafeUninitializedCapacity: room) { buffer, filled in
                needed = Int(lock.withLock { engf_log_entry(log, id, &numbers, &lengths, buffer.baseAddress, room) })
                filled = max(0, min(needed, room))
            }
            return (needed, bytes)
        }
        var (needed, bytes) = read(Self.entryRoom)
        if needed > bytes.count { (needed, bytes) = read(needed) }
        guard needed >= 0, needed == bytes.count else { return nil }
        var start = 0
        let texts = lengths.map { length in
            defer { start += Int(length) }
            return String(decoding: bytes[start..<start + Int(length)], as: UTF8.self)
        }
        func optional(_ index: Int) -> String? { texts[index].isEmpty ? nil : texts[index] }
        return LogEntry(id: numbers.seq, at: Date(timeIntervalSince1970: numbers.at), appID: texts[0], appName: texts[1],
                        action: RuleAction(rawValue: texts[2]) ?? .deny, host: texts[3], ip: texts[4], port: numbers.port,
                        transport: TransportProtocol(rawValue: texts[5]) ?? .tcp, direction: TrafficDirection(rawValue: texts[6]) ?? .outgoing,
                        interface: texts[7], country: texts[8], reason: texts[9], pid: numbers.pid, localPort: numbers.local_port,
                        ruleID: UUID(uuidString: texts[10]), bundleID: texts[11], path: texts[12], signature: texts[13],
                        userID: numbers.user < 0 ? nil : UInt32(clamping: numbers.user), startedBy: texts[14],
                        route: RouteOutcome(storedKind: optional(15), target: optional(16), ruleID: optional(17)),
                        startedFrom: LogEntry.chain(texts[18]))
    }


    private var newest: Int64 = 0
    private var routesSeen = 0
    private var removals = 0

    var progress: (newest: Int64, routesSeen: Int) { lock.withLock { (newest, routesSeen) } }
    func noteRoutes(upTo change: Int) { lock.withLock { routesSeen = change } }
    var removalsSeen: Int { lock.withLock { removals } }
    func noteRemovals(upTo count: Int) { lock.withLock { removals = count } }

    func reserve(_ count: Int) { lock.withLock { engf_log_reserve(log, count) } }
    func removeAll() { lock.withLock { engf_log_clear(log); newest = 0 } }
    func prune(before id: Int64) { lock.withLock { engf_log_prune(log, id) } }
    var first: Int64 { lock.withLock { engf_log_first(log) } }
    func last(before date: Date) -> Int64 { lock.withLock { engf_log_last_before(log, date.timeIntervalSince1970) } }

    func add(_ row: SQLRow) {
        let numbers = EngfLogNumbers(seq: row.int(0), at: row.double(1), user: row.int(2), pid: Int32(clamping: row.int(3)),
                                     port: UInt16(clamping: row.int(4)), local_port: UInt16(clamping: row.int(5)))
        withUnsafeTemporaryAllocation(of: EngfText.self, capacity: Self.textCount) { texts in
            for index in 0..<Self.textCount {
                let bytes = row.bytes(Int32(index + 6))
                texts.initializeElement(at: index, to: EngfText(bytes: bytes.baseAddress, length: bytes.count))
            }
            lock.withLock {
                engf_log_add(log, numbers, texts.baseAddress)
                newest = max(newest, numbers.seq)
            }
        }
    }
}
