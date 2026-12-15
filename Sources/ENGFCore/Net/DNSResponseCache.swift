import Foundation

public struct DNSForwardResult: Sendable, Hashable {
    public let response: Data?
    public let answeredBy: DNSUpstream?
    public let attempted: [DNSUpstream]
    public init(response: Data?, answeredBy: DNSUpstream?, attempted: [DNSUpstream]) {
        self.response = response; self.answeredBy = answeredBy; self.attempted = attempted
    }
}

enum DNSResponseWire {
    struct Summary {
        var rcode: Int
        var answerCount: Int
        var ttlOffsets: [Int]
        var minimumAnswerTTL: UInt32?
        var negativeTTL: UInt32?
    }

    static func summary(_ b: [UInt8]) -> Summary? {
        guard b.count >= 12, b[2] & 0x80 != 0, b[2] & 0x78 == 0, b[2] & 0x02 == 0 else { return nil }
        let questions = Int(b[4]) << 8 | Int(b[5]), counts = [Int(b[6]) << 8 | Int(b[7]), Int(b[8]) << 8 | Int(b[9]), Int(b[10]) << 8 | Int(b[11])]
        guard questions == 1 else { return nil }
        var at = 12
        for _ in 0..<questions { guard let n = skipName(b, at), n + 4 <= b.count else { return nil }; at = n + 4 }
        var result = Summary(rcode: Int(b[3] & 0x0F), answerCount: counts[0], ttlOffsets: [], minimumAnswerTTL: nil, negativeTTL: nil)
        for (section, count) in counts.enumerated() {
            for _ in 0..<count {
                guard let n = skipName(b, at), n + 10 <= b.count else { return nil }
                let type = Int(b[n]) << 8 | Int(b[n + 1]), ttl = u32(b, n + 4), length = Int(b[n + 8]) << 8 | Int(b[n + 9])
                let end = n + 10 + length
                guard end <= b.count else { return nil }
                if type != 41 { result.ttlOffsets.append(n + 4) }
                if section == 0, type != 41 { result.minimumAnswerTTL = min(result.minimumAnswerTTL ?? ttl, ttl) }
                if section == 1, type == 6, length >= 4 {
                    let negative = min(ttl, u32(b, end - 4))
                    result.negativeTTL = min(result.negativeTTL ?? negative, negative)
                }
                at = end
            }
        }
        return result
    }

    static func answers(_ response: [UInt8], query: [UInt8]) -> Bool {
        guard response.count >= 12, query.count >= 12, response[4] == 0, response[5] == 1, query[4] == 0, query[5] == 1,
              let r = skipName(response, 12), let q = skipName(query, 12), r + 4 <= response.count, q + 4 <= query.count,
              r == q else { return false }
        let lower: (UInt8) -> UInt8 = { (65...90).contains($0) ? $0 + 32 : $0 }
        return (12..<(r + 4)).allSatisfy { lower(response[$0]) == lower(query[$0]) }
    }

    private static func u32(_ b: [UInt8], _ i: Int) -> UInt32 { UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3]) }

    private static func skipName(_ b: [UInt8], _ start: Int) -> Int? {
        var i = start
        while i < b.count {
            let length = Int(b[i])
            if length == 0 { return i + 1 }
            if length & 0xC0 == 0xC0 { return i + 2 <= b.count ? i + 2 : nil }
            if length & 0xC0 != 0 { return nil }
            i += 1 + length
        }
        return nil
    }
}

public final class DNSResponseCache: @unchecked Sendable {
    public struct Limits: Sendable, Hashable {
        public var maximumEntries = 2_048
        public var maximumBytes = 4 * 1_048_576
        public var maximumTTL: TimeInterval = 3_600
        public var maximumNegativeTTL: TimeInterval = 900
        public init() {}
    }

    public struct Key: Hashable, Sendable { fileprivate let scope: String; fileprivate let wire: Data }

    private struct Entry {
        var response: Data
        var ttlOffsets: [Int]
        var storedAt: Date
        var expires: Date
        var answeredBy: DNSUpstream?
        var used: UInt64
    }

    private let limits: Limits
    private let clock: @Sendable () -> Date
    private let lock = NSLock()
    private var entries: [Key: Entry] = [:]
    private var bytes = 0
    private var tick: UInt64 = 0
    private var generationValue = 0
    private var flights: [Key: (id: UInt64, task: Task<DNSForwardResult, Never>)] = [:]
    private var flightCounter: UInt64 = 0

    public init(limits: Limits = Limits(), clock: @escaping @Sendable () -> Date = { Date() }) {
        self.limits = limits; self.clock = clock
    }

    public var count: Int { lock.withLock { entries.count } }
    public var byteCount: Int { lock.withLock { bytes } }
    public var generation: Int { lock.withLock { generationValue } }

    public func key(scope: String, query: Data) -> Key? {
        query.count > 12 ? Key(scope: scope, wire: Data(query.dropFirst(2))) : nil
    }

    public func invalidate() {
        lock.withLock {
            generationValue += 1
            entries.removeAll(); bytes = 0
            flights.removeAll()
        }
    }

    public func lookup(_ key: Key, id: Data) -> (response: Data, answeredBy: DNSUpstream?)? {
        let now = clock()
        return lock.withLock {
            guard var entry = entries[key] else { return nil }
            guard entry.expires > now else { entries[key] = nil; bytes -= entry.response.count; return nil }
            tick += 1; entry.used = tick; entries[key] = entry
            return (Self.aged(entry, at: now, id: id), entry.answeredBy)
        }
    }

    public func coalesce(_ key: Key, work: @escaping @Sendable () async -> DNSForwardResult) async -> (result: DNSForwardResult, joined: Bool) {
        let (task, joined): (Task<DNSForwardResult, Never>, Bool) = lock.withLock {
            if let running = flights[key] { return (running.task, true) }
            flightCounter += 1
            let id = flightCounter, started = generationValue
            let task = Task<DNSForwardResult, Never> {
                let result = await work()
                self.finish(key, id: id, generation: started, result)
                return result
            }
            flights[key] = (id, task)
            return (task, false)
        }
        return (await task.value, joined)
    }

    private func finish(_ key: Key, id: UInt64, generation: Int, _ result: DNSForwardResult) {
        let now = clock()
        lock.withLock {
            if flights[key]?.id == id { flights[key] = nil }
            guard generation == generationValue, let response = result.response,
                  DNSResponseWire.answers([UInt8](response), query: [0, 0] + [UInt8](key.wire)),
                  let entry = makeEntry(response, answeredBy: result.answeredBy, now: now) else { return }
            if let old = entries[key] { bytes -= old.response.count }
            entries[key] = entry
            bytes += entry.response.count
            evict()
        }
    }

    private func makeEntry(_ response: Data, answeredBy: DNSUpstream?, now: Date) -> Entry? {
        guard response.count <= 4_096, let summary = DNSResponseWire.summary([UInt8](response)) else { return nil }
        let ttl: UInt32?, cap: TimeInterval
        switch summary.rcode {
        case 0 where summary.answerCount > 0: ttl = summary.minimumAnswerTTL; cap = limits.maximumTTL
        case 0, 3: ttl = summary.negativeTTL; cap = limits.maximumNegativeTTL
        default: return nil
        }
        guard let ttl, ttl > 0 else { return nil }
        let life = min(TimeInterval(ttl), cap)
        tick += 1
        return Entry(response: response, ttlOffsets: summary.ttlOffsets, storedAt: now, expires: now.addingTimeInterval(life),
                     answeredBy: answeredBy, used: tick)
    }

    private func evict() {
        guard entries.count > limits.maximumEntries || bytes > limits.maximumBytes else { return }
        let targetEntries = limits.maximumEntries * 9 / 10, targetBytes = limits.maximumBytes * 9 / 10
        for (key, entry) in entries.sorted(by: { $0.value.used < $1.value.used }) {
            guard entries.count > targetEntries || bytes > targetBytes else { break }
            entries[key] = nil; bytes -= entry.response.count
        }
    }

    private static func aged(_ entry: Entry, at now: Date, id: Data) -> Data {
        var b = [UInt8](entry.response)
        if id.count >= 2 { b[0] = id[id.startIndex]; b[1] = id[id.startIndex + 1] }
        let elapsed = UInt32(max(0, now.timeIntervalSince(entry.storedAt)))
        let remaining = UInt32(max(1, entry.expires.timeIntervalSince(now).rounded(.up)))
        for offset in entry.ttlOffsets {
            let ttl = UInt32(b[offset]) << 24 | UInt32(b[offset + 1]) << 16 | UInt32(b[offset + 2]) << 8 | UInt32(b[offset + 3])
            let aged = min(ttl > elapsed ? ttl - elapsed : 0, remaining)
            b[offset] = UInt8(aged >> 24); b[offset + 1] = UInt8((aged >> 16) & 0xFF); b[offset + 2] = UInt8((aged >> 8) & 0xFF); b[offset + 3] = UInt8(aged & 0xFF)
        }
        return Data(b)
    }
}
