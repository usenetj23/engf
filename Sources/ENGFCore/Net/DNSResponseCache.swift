import ENGFRust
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

    public struct Key: Hashable, Sendable { fileprivate let bytes: [UInt8]; fileprivate let question: Int }

    private let clock: @Sendable () -> Date
    private let lock = NSLock()
    private let cache: OpaquePointer?
    private var servers: [DNSUpstream?] = []
    private var numbers: [DNSUpstream?: UInt32] = [:]
    private static let mostServers = 4_096
    private var flights: [Key: (id: UInt64, task: Task<DNSForwardResult, Never>)] = [:]
    private var flightCounter: UInt64 = 0

    public init(limits: Limits = Limits(), clock: @escaping @Sendable () -> Date = { Date() }) {
        self.clock = clock
        cache = engf_dns_cache_new(EngfDNSCacheLimits(entries: limits.maximumEntries, bytes: limits.maximumBytes,
                                                      lifetime: limits.maximumTTL, negative_lifetime: limits.maximumNegativeTTL))
    }

    deinit { engf_dns_cache_free(cache) }

    private var state: EngfDNSCacheState { lock.withLock { engf_dns_cache_state(cache) } }
    public var count: Int { state.entries }
    public var byteCount: Int { state.bytes }
    public var generation: Int { Int(state.generation) }

    public func key(scope: String, query: Data) -> Key? {
        guard query.count > 12 else { return nil }
        let scope = Array(scope.utf8) + [0]
        return Key(bytes: scope + [0, 0] + query.dropFirst(2), question: scope.count)
    }

    public func invalidate() { lock.withLock { drop() } }

    private func drop() {
        engf_dns_cache_clear(cache)
        servers.removeAll(); numbers.removeAll(); flights.removeAll()
    }

    public func lookup(_ key: Key, id: Data) -> (response: Data, answeredBy: DNSUpstream?)? {
        let now = clock().timeIntervalSinceReferenceDate, id = id.prefix(2).reduce(0) { $0 << 8 | UInt16($1) }
        return lock.withLock {
            var server: UInt32 = 0
            let reply = WireReader.filled(room: 4_096) { engf_dns_cache_find(cache, key.bytes, key.bytes.count, id, now, &server, $0, $1) }
            guard !reply.isEmpty, servers.indices.contains(Int(server)) else { return nil }
            return (Data(reply), servers[Int(server)])
        }
    }

    public func coalesce(_ key: Key, work: @escaping @Sendable () async -> DNSForwardResult) async -> (result: DNSForwardResult, joined: Bool) {
        let (task, joined): (Task<DNSForwardResult, Never>, Bool) = lock.withLock {
            if let running = flights[key] { return (running.task, true) }
            flightCounter += 1
            let id = flightCounter, started = engf_dns_cache_state(cache).generation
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

    private func finish(_ key: Key, id: UInt64, generation: UInt64, _ result: DNSForwardResult) {
        let now = clock().timeIntervalSinceReferenceDate
        lock.withLock {
            if flights[key]?.id == id { flights[key] = nil }
            guard let response = result.response, generation == engf_dns_cache_state(cache).generation else { return }
            if numbers[result.answeredBy] == nil {
                if servers.count >= Self.mostServers { drop() }
                numbers[result.answeredBy] = UInt32(servers.count)
                servers.append(result.answeredBy)
            }
            let reply = [UInt8](response)
            _ = engf_dns_cache_keep(cache, key.bytes, key.bytes.count, key.question, reply, reply.count, numbers[result.answeredBy] ?? 0,
                                    engf_dns_cache_state(cache).generation, now)
        }
    }
}
