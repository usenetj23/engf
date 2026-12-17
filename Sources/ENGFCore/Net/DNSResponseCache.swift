import Foundation

public struct DNSForwardResult: Sendable, Hashable {
    public let response: Data?
    public let answeredBy: DNSUpstream?
    public let attempted: [DNSUpstream]
    public init(response: Data?, answeredBy: DNSUpstream?, attempted: [DNSUpstream]) {
        self.response = response; self.answeredBy = answeredBy; self.attempted = attempted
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
        DNSResponseWire.age(&b, ttlOffsets: entry.ttlOffsets, elapsed: elapsed, remaining: remaining)
        return Data(b)
    }
}
