import Foundation

public struct DNSQueryRecord: Codable, Sendable, Hashable {
    public enum Result: String, Codable, Sendable { case answered, blocked, overridden, failed, refused
        case cached
    }

    public var time: Date
    public var name: String
    public var type: String
    public var application: String?
    public var result: Result
    public var resolver: String?
    public var milliseconds: Int?
    public var wouldBlock: String?

    public init(time: Date, name: String, type: String, application: String?, result: Result, resolver: String?, milliseconds: Int?,
                wouldBlock: String? = nil) {
        self.time = time; self.name = name; self.type = type; self.application = application
        self.result = result; self.resolver = resolver; self.milliseconds = milliseconds; self.wouldBlock = wouldBlock
    }
}

public struct DNSResolverCount: Codable, Sendable, Hashable {
    public var resolver: String
    public var answered: Int
    public var failed: Int
    public var totalMilliseconds: Int

    public init(resolver: String, answered: Int, failed: Int, totalMilliseconds: Int) {
        self.resolver = resolver; self.answered = answered; self.failed = failed; self.totalMilliseconds = totalMilliseconds
    }

    public var averageMilliseconds: Int? { answered == 0 ? nil : totalMilliseconds / answered }
}

public struct DNSCacheCounts: Codable, Sendable, Hashable {
    public var hits: Int
    public var coalesced: Int
    public init(hits: Int = 0, coalesced: Int = 0) { self.hits = hits; self.coalesced = coalesced }
}

public struct DNSLogSnapshot: Codable, Sendable, Hashable {
    public var entries: [DNSQueryRecord]
    public var resolvers: [DNSResolverCount]
    public var cache: DNSCacheCounts?

    public init(entries: [DNSQueryRecord], resolvers: [DNSResolverCount], cache: DNSCacheCounts? = nil) {
        self.entries = entries; self.resolvers = resolvers; self.cache = cache
    }
}

public final class DNSQueryLog: @unchecked Sendable {
    public static let defaultCapacity = 4_000
    private static let maxResolvers = 64

    private let capacity: Int
    private let lock = NSLock()
    private var entries: [DNSQueryRecord] = []
    private var counts: [String: DNSResolverCount] = [:]
    private var cacheCounts = DNSCacheCounts()

    public init(capacity: Int = DNSQueryLog.defaultCapacity) { self.capacity = max(1, capacity) }

    public func record(_ event: ResolvedQuery, application: String?, milliseconds: Int, at time: Date = Date(), wouldBlock: String? = nil) {
        let result: DNSQueryRecord.Result
        var resolver: String?
        var failed: [String] = []
        switch event.outcome {
        case .answeredBlocked: result = .blocked
        case .answeredOverride: result = .overridden
        case .forwarded(let upstream): result = .answered; resolver = upstream.logName
        case .cached(let upstream, _): result = .cached; resolver = upstream?.logName
        case .upstreamFailed(let attempted): result = .failed; failed = attempted.map(\.logName); resolver = failed.last
        case .localAnswerFailed: result = .failed
        case .malformed, .oversized, .overloaded: result = .refused
        case .ignored: return
        }
        let entry = DNSQueryRecord(time: time, name: event.name ?? "", type: event.qtype?.description ?? "", application: application,
                                   result: result, resolver: resolver, milliseconds: result == .answered || result == .failed ? milliseconds : nil,
                                   wouldBlock: result == .answered || result == .cached ? wouldBlock : nil)
        lock.withLock {
            entries.append(entry)
            if case .cached(_, let coalesced) = event.outcome { if coalesced { cacheCounts.coalesced += 1 } else { cacheCounts.hits += 1 } }
            if entries.count > capacity + capacity / 8 { entries.removeFirst(entries.count - capacity) }
            if result == .answered, let resolver { bump(resolver) { $0.answered += 1; $0.totalMilliseconds += milliseconds } }
            for name in failed { bump(name) { $0.failed += 1 } }
        }
    }

    private func bump(_ name: String, _ change: (inout DNSResolverCount) -> Void) {
        if counts[name] == nil, counts.count >= Self.maxResolvers { return }
        var count = counts[name] ?? DNSResolverCount(resolver: name, answered: 0, failed: 0, totalMilliseconds: 0)
        change(&count)
        counts[name] = count
    }

    public func snapshot() -> DNSLogSnapshot {
        lock.withLock { DNSLogSnapshot(entries: Array(entries.suffix(capacity)), resolvers: counts.values.sorted { $0.resolver < $1.resolver }, cache: cacheCounts == DNSCacheCounts() ? nil : cacheCounts) }
    }

    public func clear() {
        lock.withLock { entries.removeAll(); counts.removeAll(); cacheCounts = DNSCacheCounts() }
    }
}

extension DNSUpstream {
    public var logName: String {
        let named: String
        switch kind {
        case .plain(let host, let port): named = port == 53 ? "UDP \(host)" : "UDP \(host):\(port)"
        case .dot(let host, let port): named = port == 853 ? "DoT \(host)" : "DoT \(host):\(port)"
        case .doq(let host, let port): named = port == 853 ? "DoQ \(host)" : "DoQ \(host):\(port)"
        case .doh: named = "DoH \(host ?? "unknown")"
        }
        return label.map { "\($0) (\(named))" } ?? named
    }
}
