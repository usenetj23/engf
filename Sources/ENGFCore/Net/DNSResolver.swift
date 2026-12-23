
import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(Network)
import Network
#endif


public protocol DNSQueryTransport: Sendable {
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data
}

public enum DNSQueryTransportError: Error, Sendable, Hashable {
    case hostResolutionFailed(String)
    case socketFailed(String)
    case sendFailed(String)
    case receiveFailed(String)
    case timedOut
    case dotFailed(String)
    case httpStatus(Int)
    case emptyResponse
    case invalidURL
    case invalidUpstream
}

public final class NetworkDNSQueryTransport: DNSQueryTransport, Sendable {
    private let session: URLSession
    private let plainTimeout: TimeInterval
    private let dotTimeout: TimeInterval
    private let dohTimeout: TimeInterval
    private let backedDoHTimeout: TimeInterval
    private let connectTimeout: TimeInterval

    public init(session: URLSession = .shared,
                plainTimeout: TimeInterval = 5,
                dotTimeout: TimeInterval = 5,
                dohTimeout: TimeInterval = 10,
                backedDoHTimeout: TimeInterval = 5,
                connectTimeout: TimeInterval = 2.5) {
        self.session = session
        self.plainTimeout = plainTimeout
        self.dotTimeout = dotTimeout
        self.dohTimeout = dohTimeout
        self.backedDoHTimeout = backedDoHTimeout
        self.connectTimeout = connectTimeout
    }

    func connectLimit(for upstream: DNSUpstream) -> TimeInterval {
        upstream.bootstrapAddresses.count > 1 ? connectTimeout : .infinity
    }

    func dohLimit(for upstream: DNSUpstream) -> TimeInterval {
        DNSResolverPreset.unfilteredOperator(of: upstream) == nil ? dohTimeout : min(dohTimeout, backedDoHTimeout)
    }

    public func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        let connectLimit = connectLimit(for: upstream), dohTimeout = dohLimit(for: upstream)
        switch upstream.kind {
        case .plain(let host, let port):
            return try await sendPlainUDP(query, host: host, port: port)
        case .dot(let host, let port):
            return try await Self.atEachAddress(upstream.bootstrapAddresses) { try await sendDoT(query, host: host, port: port, addresses: $0, connectLimit: connectLimit) }
        case .doq(let host, let port):
            return try await Self.atEachAddress(upstream.bootstrapAddresses) { try await sendDoQ(query, host: host, port: port, addresses: $0, connectLimit: connectLimit) }
        case .doh(let url):
            if let parsed = URL(string: url), let host = parsed.host, IPAddress(host) == nil, !upstream.bootstrapAddresses.isEmpty {
                return try await Self.atEachAddress(upstream.bootstrapAddresses) {
                    try await DoHByAddress.send(query, url: parsed, addresses: $0, timeout: dohTimeout, connectLimit: connectLimit)
                }
            }
            return try await sendDoH(query, urlString: url, timeout: dohTimeout)
        }
    }

    static func atEachAddress(_ addresses: [String], _ send: ([String]) async throws -> Data) async throws -> Data {
        guard !addresses.isEmpty else { return try await send([]) }
        var lastError: any Error = DNSQueryTransportError.invalidUpstream
        for address in addresses {
            do { return try await send([address]) } catch { lastError = error }
        }
        throw lastError
    }


    private func sendDoQ(_ query: Data, host: String, port: UInt16, addresses: [String], connectLimit: TimeInterval) async throws -> Data {
        guard query.count >= 2, query.count <= Int(UInt16.max), NWEndpoint.Port(rawValue: port) != nil else {
            throw DNSQueryTransportError.invalidUpstream
        }
        let originalID = query.prefix(2)
        let wire = Data([0, 0]) + query.dropFirst(2)
        var reply: Data
        do {
            let (group, reused) = try await DoQSessions.shared.group(host: host, port: port, timeout: min(connectLimit, dotTimeout), addresses: addresses)
            do { reply = try await Self.exchange(wire, on: group, timeout: dotTimeout) } catch where reused {
                DoQSessions.shared.drop(host: host, port: port, addresses: addresses)
                let (fresh, _) = try await DoQSessions.shared.group(host: host, port: port, timeout: min(connectLimit, dotTimeout), addresses: addresses)
                reply = try await Self.exchange(wire, on: fresh, timeout: dotTimeout)
            }
        }
        guard reply.count >= 2 else { throw DNSQueryTransportError.emptyResponse }
        reply.replaceSubrange(0..<2, with: originalID)
        return reply
    }

    private static func exchange(_ wire: Data, on group: NWConnectionGroup, timeout: TimeInterval) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let box = OneShotContinuation()
            guard let stream = NWConnection(from: group) else {
                box.resume(continuation, throwing: DNSQueryTransportError.dotFailed("no QUIC stream"))
                return
            }
            let timer = DispatchWorkItem {
                box.resume(continuation, throwing: DNSQueryTransportError.timedOut)
                stream.cancel()
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
            stream.start(queue: DoQSessions.queue)
            stream.send(content: DNSStreamFraming.frame(wire), contentContext: .finalMessage, isComplete: true,
                        completion: .contentProcessed { error in
                if let error {
                    box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                    stream.cancel()
                    return
                }
                receiveFramedReply(on: stream, box: box, continuation: continuation)
            })
        }
    }


    private func sendPlainUDP(_ query: Data, host: String, port: UInt16) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            Thread.detachNewThread {
                do {
                    let data = try Self.blockingUDPExchange(query: query, host: host, port: port, timeout: self.plainTimeout)
                    continuation.resume(returning: data)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func blockingUDPExchange(query: Data, host: String, port: UInt16, timeout: TimeInterval) throws -> Data {
        var storage = sockaddr_storage()
        var storageLen: socklen_t = 0

        var v4 = sockaddr_in()
        var v6 = sockaddr_in6()
        var resolved = false
        if inet_pton(AF_INET, host, &v4.sin_addr) == 1 {
            v4.sin_family = sa_family_t(AF_INET)
            v4.sin_port = port.bigEndian
            copyIntoStorage(v4, into: &storage, length: &storageLen)
            resolved = true
        } else if host.contains(":"), inet_pton(AF_INET6, host, &v6.sin6_addr) == 1 {
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_port = port.bigEndian
            copyIntoStorage(v6, into: &storage, length: &storageLen)
            resolved = true
        }
        if !resolved {
            var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_DGRAM,
                                 ai_protocol: IPPROTO_UDP, ai_addrlen: 0, ai_canonname: nil,
                                 ai_addr: nil, ai_next: nil)
            var result: UnsafeMutablePointer<addrinfo>?
            let rc = host.withCString { h -> Int32 in
                String(port).withCString { s in getaddrinfo(h, s, &hints, &result) }
            }
            guard rc == 0, let result else {
                throw DNSQueryTransportError.hostResolutionFailed(host)
            }
            defer { freeaddrinfo(result) }
            let node = result.pointee
            guard let addrPtr = node.ai_addr, node.ai_addrlen > 0,
                  node.ai_addrlen <= UInt32(MemoryLayout<sockaddr_storage>.size) else {
                throw DNSQueryTransportError.hostResolutionFailed(host)
            }
            addrPtr.withMemoryRebound(to: UInt8.self, capacity: Int(node.ai_addrlen)) { src in
                withUnsafeMutablePointer(to: &storage) { dstPtr in
                    dstPtr.withMemoryRebound(to: UInt8.self, capacity: MemoryLayout<sockaddr_storage>.size) { dst in
                        let count = min(Int(node.ai_addrlen), MemoryLayout<sockaddr_storage>.size)
                        dst.update(from: src, count: count)
                    }
                }
            }
            storageLen = socklen_t(node.ai_addrlen)
        }

        let fd = socket(Int32(storage.ss_family), SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw DNSQueryTransportError.socketFailed(String(cString: strerror(errno)))
        }
        defer { close(fd) }

        let connected = withUnsafePointer(to: storage) { sptr in
            sptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, storageLen) == 0
            }
        }
        guard connected else {
            throw DNSQueryTransportError.socketFailed(String(cString: strerror(errno)))
        }

        let sent = query.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return Darwin.send(fd, base, raw.count, 0) == raw.count
        }
        guard sent else {
            throw DNSQueryTransportError.sendFailed(String(cString: strerror(errno)))
        }

        let queryID: [UInt8] = query.count >= 2 ? [query[query.startIndex], query[query.startIndex + 1]] : []
        let deadline = Date().addingTimeInterval(timeout)
        var buf = [UInt8](repeating: 0, count: 65_536)
        while true {
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else { throw DNSQueryTransportError.timedOut }
            try setReceiveTimeout(fd, seconds: remaining)
            let n = buf.withUnsafeMutableBytes { raw -> ssize_t in
                recv(fd, raw.baseAddress, raw.count, 0)
            }
            if n < 0 {
                let code = errno
                if code == EAGAIN || code == EWOULDBLOCK { throw DNSQueryTransportError.timedOut }
                if code == EINTR { continue }
                throw DNSQueryTransportError.receiveFailed(String(cString: strerror(code)))
            }
            guard n >= 2, Array(buf[0..<2]) == queryID else { continue }
            return Data(buf[0..<Int(n)])
        }
    }

    static func receiveTimeout(seconds: TimeInterval) -> timeval {
        let clamped = max(0, seconds)
        let whole = clamped.rounded(.down)
        var tv = timeval(tv_sec: Int(whole), tv_usec: Int32(min(999_999, (clamped - whole) * 1_000_000)))
        if tv.tv_sec == 0 && tv.tv_usec == 0 { tv.tv_usec = 1 }
        return tv
    }

    private static func setReceiveTimeout(_ fd: Int32, seconds: TimeInterval) throws {
        var tv = receiveTimeout(seconds: seconds)
        let rc = withUnsafePointer(to: &tv) { p in
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, p, socklen_t(MemoryLayout<timeval>.size))
        }
        guard rc == 0 else {
            throw DNSQueryTransportError.socketFailed("SO_RCVTIMEO: \(String(cString: strerror(errno)))")
        }
    }

    private static func copyIntoStorage<T>(_ value: T, into storage: inout sockaddr_storage, length: inout socklen_t) {
        withUnsafePointer(to: value) { src in
            withUnsafeMutablePointer(to: &storage) { dst in
                dst.withMemoryRebound(to: UInt8.self, capacity: MemoryLayout<T>.size) { d in
                    src.withMemoryRebound(to: UInt8.self, capacity: MemoryLayout<T>.size) { s in
                        d.update(from: s, count: min(MemoryLayout<T>.size, MemoryLayout<sockaddr_storage>.size))
                    }
                }
            }
        }
        length = socklen_t(MemoryLayout<T>.size)
    }


    func sendDoT(_ query: Data, host: String, port: UInt16, addresses: [String], connectLimit: TimeInterval) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let box = OneShotContinuation()
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                box.resume(continuation, throwing: DNSQueryTransportError.invalidUpstream)
                return
            }
            let target = DNSBootstrap.target(host: host, addresses: addresses)
            let conn = NWConnection(host: NWEndpoint.Host(target.connect), port: nwPort,
                                    using: NWParameters(tls: DNSBootstrap.tls(serverName: target.serverName)))
            let queue = DispatchQueue(label: "io.github.usenetj23.engf.dns.dot")
            let timeoutItem = DispatchWorkItem {
                box.resume(continuation, throwing: DNSQueryTransportError.timedOut)
                conn.cancel()
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + dotTimeout, execute: timeoutItem)
            let connecting = DNSBootstrap.connectLimit(connectLimit, below: dotTimeout) {
                box.resume(continuation, throwing: DNSQueryTransportError.timedOut)
                conn.cancel()
            }

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connecting?.cancel()
                    guard query.count <= Int(UInt16.max) else {
                        box.resume(continuation, throwing: DNSQueryTransportError.sendFailed("query too large for a stream frame"))
                        conn.cancel()
                        return
                    }
                    conn.send(content: DNSStreamFraming.frame(query), contentContext: .defaultStream, isComplete: false,
                              completion: .contentProcessed { error in
                        if let error {
                            box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                            conn.cancel()
                            return
                        }
                        Self.receiveFramedReply(on: conn, box: box, continuation: continuation)
                    })
                case .failed(let error), .waiting(let error):
                    box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                    conn.cancel()
                case .cancelled:
                    box.resume(continuation, throwing: DNSQueryTransportError.dotFailed("connection cancelled"))
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
    }

    private static func receiveFramedReply(on conn: NWConnection, box: OneShotContinuation,
                                           continuation: CheckedContinuation<Data, Error>) {
        conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { prefix, _, _, error in
            if let error {
                box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                conn.cancel()
                return
            }
            guard let prefix, let length = DNSStreamFraming.length(ofPrefix: prefix) else {
                box.resume(continuation, throwing: DNSQueryTransportError.emptyResponse)
                conn.cancel()
                return
            }
            guard length > 0 else {
                box.resume(continuation, throwing: DNSQueryTransportError.emptyResponse)
                conn.cancel()
                return
            }
            conn.receive(minimumIncompleteLength: length, maximumLength: length) { body, _, _, error in
                if let error {
                    box.resume(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                } else if let body, body.count == length {
                    box.resume(continuation, returning: body)
                } else {
                    box.resume(continuation, throwing: DNSQueryTransportError.emptyResponse)
                }
                conn.cancel()
            }
        }
    }


    func sendDoH(_ query: Data, urlString: String, timeout: TimeInterval) async throws -> Data {
        guard let url = URL(string: urlString), url.scheme?.lowercased() == "https" else {
            throw DNSQueryTransportError.invalidURL
        }

        var post = URLRequest(url: url)
        post.httpMethod = "POST"
        post.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        post.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        post.httpBody = query
        post.timeoutInterval = timeout

        do {
            let (data, response) = try await session.data(for: post)
            if let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), !data.isEmpty {
                return data
            }
        } catch let error as URLError where error.code == .timedOut {
            throw DNSQueryTransportError.timedOut
        } catch {
        }

        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw DNSQueryTransportError.invalidURL
        }
        var items = components.queryItems ?? []
        items.append(URLQueryItem(name: "dns", value: Self.base64URL(query)))
        components.queryItems = items
        guard let getRequest = components.url else {
            throw DNSQueryTransportError.invalidURL
        }
        var get = URLRequest(url: getRequest)
        get.httpMethod = "GET"
        get.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        get.timeoutInterval = timeout

        let (data, response) = try await session.data(for: get)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let status = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw DNSQueryTransportError.httpStatus(status)
        }
        guard !data.isEmpty else { throw DNSQueryTransportError.emptyResponse }
        return data
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

final class DoQSessions: @unchecked Sendable {
    static let shared = DoQSessions()
    static let queue = DispatchQueue(label: "io.github.usenetj23.engf.dns.doq")
    static let idle: TimeInterval = 30

    private struct Session { var group: NWConnectionGroup; var lastUsed: Date }
    private let lock = NSLock()
    private var sessions: [String: Session] = [:]
    private var connecting: [String: Task<NWConnectionGroup, Error>] = [:]
    typealias Connect = @Sendable (String, UInt16, TimeInterval, [String]) async throws -> NWConnectionGroup
    private let connect: Connect

    init(connect: @escaping Connect = { try await DoQSessions.connect(host: $0, port: $1, timeout: $2, addresses: $3) }) { self.connect = connect }

    private static func key(_ host: String, _ port: UInt16, _ addresses: [String]) -> String {
        "\(host.lowercased()):\(port) \(addresses.joined(separator: ","))"
    }

    func group(host: String, port: UInt16, timeout: TimeInterval, addresses: [String] = []) async throws -> (NWConnectionGroup, reused: Bool) {
        let key = Self.key(host, port, addresses)
        enum Found { case kept(NWConnectionGroup), pending(Task<NWConnectionGroup, Error>) }
        let found: Found = lock.withLock {
            if var session = sessions[key], session.group.state == .ready {
                session.lastUsed = Date()
                sessions[key] = session
                return .kept(session.group)
            }
            if let task = connecting[key] { return .pending(task) }
            let connect = self.connect
            let task = Task { try await connect(host, port, timeout, addresses) }
            connecting[key] = task
            return .pending(task)
        }
        switch found {
        case .kept(let group):
            return (group, true)
        case .pending(let task):
            let result = await task.result
            let group: NWConnectionGroup? = try? result.get()
            let replaced: NWConnectionGroup? = lock.withLock {
                guard connecting[key] == task else { return nil }
                connecting[key] = nil
                guard let group else { return nil }
                let old = sessions[key]?.group
                sessions[key] = Session(group: group, lastUsed: Date())
                watch(group, key)
                return old === group ? nil : old
            }
            replaced?.cancel()
            if replaced != nil || group != nil { scheduleIdleCheck(key) }
            return (try result.get(), false)
        }
    }

    private static func connect(host: String, port: UInt16, timeout: TimeInterval, addresses: [String]) async throws -> NWConnectionGroup {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw DNSQueryTransportError.invalidUpstream }
        let target = DNSBootstrap.target(host: host, addresses: addresses)
        let group = NWConnectionGroup(with: NWMultiplexGroup(to: .hostPort(host: NWEndpoint.Host(target.connect), port: nwPort)),
                                      using: NWParameters(quic: DNSBootstrap.quic(serverName: target.serverName)))
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let box = OneShotContinuation()
            let timer = DispatchWorkItem {
                if box.resumeVoid(continuation, throwing: DNSQueryTransportError.timedOut) { group.cancel() }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
            group.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    box.resumeVoid(continuation, throwing: nil)
                case .failed(let error):
                    box.resumeVoid(continuation, throwing: DNSQueryTransportError.dotFailed(String(describing: error)))
                case .cancelled:
                    box.resumeVoid(continuation, throwing: DNSQueryTransportError.dotFailed("connection cancelled"))
                default:
                    break
                }
            }
            group.start(queue: queue)
        }
        return group
    }

    private func watch(_ group: NWConnectionGroup, _ key: String) {
        group.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.forget(key, group)
            default: break
            }
        }
    }

    func drop(host: String, port: UInt16, addresses: [String] = []) {
        let group = lock.withLock { sessions.removeValue(forKey: Self.key(host, port, addresses))?.group }
        group?.cancel()
    }

    private func forget(_ key: String, _ group: NWConnectionGroup) {
        lock.withLock { if sessions[key]?.group === group { sessions[key] = nil } }
    }

    private func scheduleIdleCheck(_ key: String) {
        Self.queue.asyncAfter(deadline: .now() + Self.idle) { [weak self] in
            guard let self else { return }
            let (expired, stillOpen): (NWConnectionGroup?, Bool) = self.lock.withLock {
                guard let session = self.sessions[key] else { return (nil, false) }
                guard Date().timeIntervalSince(session.lastUsed) >= Self.idle else { return (nil, true) }
                self.sessions[key] = nil
                return (session.group, false)
            }
            expired?.cancel()
            if stillOpen { self.scheduleIdleCheck(key) }
        }
    }
}

final class OneShotContinuation: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false

    private func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if resumed { return false }
        resumed = true
        return true
    }

    func resume(_ continuation: CheckedContinuation<Data, Error>, returning data: Data) {
        guard claim() else { return }
        continuation.resume(returning: data)
    }

    func resume(_ continuation: CheckedContinuation<Data, Error>, throwing error: Error) {
        guard claim() else { return }
        continuation.resume(throwing: error)
    }

    @discardableResult
    func resumeVoid(_ continuation: CheckedContinuation<Void, Error>, throwing error: Error?) -> Bool {
        guard claim() else { return false }
        if let error { continuation.resume(throwing: error) } else { continuation.resume() }
        return true
    }
}

public enum DNSStreamFraming {
    public static func frame(_ message: Data) -> Data {
        let length = UInt16(truncatingIfNeeded: message.count)
        var out = Data([UInt8(length >> 8), UInt8(length & 0xff)])
        out.append(message)
        return out
    }

    public static func length(ofPrefix prefix: Data) -> Int? {
        guard prefix.count >= 2 else { return nil }
        let start = prefix.startIndex
        return Int(prefix[start]) << 8 | Int(prefix[start + 1])
    }
}


public struct ResolvedQuery: Sendable, Hashable {
    public enum Outcome: Sendable, Hashable {
        case answeredBlocked(matched: String)
        case answeredOverride
        case forwarded(upstream: DNSUpstream)
        case cached(upstream: DNSUpstream?, coalesced: Bool)
        case upstreamFailed(attempted: [DNSUpstream])
        case malformed(reason: String)
        case ignored
        case overloaded
        case oversized(bytes: Int)
        case localAnswerFailed(reason: String)
    }

    public let id: UInt16?
    public let name: String?
    public let qtype: DNSRecordType?
    public let decision: DNSFirewallDecision?
    public let outcome: Outcome
    public let responseBytes: Int

    public init(id: UInt16? = nil, name: String? = nil, qtype: DNSRecordType? = nil,
                decision: DNSFirewallDecision? = nil, outcome: Outcome, responseBytes: Int = 0) {
        self.id = id
        self.name = name
        self.qtype = qtype
        self.decision = decision
        self.outcome = outcome
        self.responseBytes = responseBytes
    }
}

public struct ResolveOutcome: Sendable, Hashable {
    public let response: Data?
    public let event: ResolvedQuery

    public init(response: Data?, event: ResolvedQuery) {
        self.response = response
        self.event = event
    }
}


public enum DNSResolverError: Error, Sendable, Hashable {
    case alreadyRunning
    case invalidAddress(String)
    case socketFailed(String)
    case bindFailed(String)
}

public final class DNSResolver: @unchecked Sendable {
    public static let defaultPort: UInt16 = 5354
    public static let defaultAddress = "127.0.0.1"
    public static let defaultMaxInFlight = 64

    private let lock = NSLock()
    private var _activeProfile: String
    private var running = false
    private var socketFD: Int32 = -1
    private var socketGeneration = 0
    private var boundPortValue: UInt16?
    private var readerDone: DispatchSemaphore?
    private var wakePipe: [Int32] = [-1, -1]
    private var inFlight = 0
    private var preferredUpstream: DNSUpstream?
    private var preferredSince = Date.distantPast
    private var failedProbes = 0
    private var eventContinuations: [UUID: AsyncStream<ResolvedQuery>.Continuation] = [:]

    public let policy: DNSFirewallPolicy
    public let upstreams: DNSUpstreamSet
    private let transport: any DNSQueryTransport
    private let cache: DNSResponseCache?
    private let cacheScope: String
    public let maxInFlight: Int
    public let primaryRetryInterval: TimeInterval
    public static let defaultPrimaryRetryInterval: TimeInterval = 60
    static let maxBackoffSteps = 5

    static func retryWindow(base: TimeInterval, failedProbes: Int) -> TimeInterval {
        base * Double(1 << max(0, min(failedProbes, maxBackoffSteps) - 1))
    }

    public var activeProfile: String {
        get { lock.lock(); defer { lock.unlock() }; return _activeProfile }
        set { lock.lock(); _activeProfile = newValue; lock.unlock() }
    }

    public var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return running
    }

    public var boundPort: UInt16? {
        lock.lock(); defer { lock.unlock() }
        return boundPortValue
    }

    public init(policy: DNSFirewallPolicy,
                upstreams: DNSUpstreamSet,
                transport: any DNSQueryTransport = NetworkDNSQueryTransport(),
                activeProfile: String = "default",
                maxInFlight: Int = DNSResolver.defaultMaxInFlight,
                primaryRetryInterval: TimeInterval = DNSResolver.defaultPrimaryRetryInterval,
                cache: DNSResponseCache? = nil, cacheScope: String = "") {
        self.cache = cache
        self.cacheScope = cacheScope
        self.policy = policy
        self.upstreams = upstreams
        self.transport = transport
        self._activeProfile = activeProfile
        self.maxInFlight = max(1, maxInFlight)
        self.primaryRetryInterval = max(0, primaryRetryInterval)
    }

    deinit {
        lock.lock()
        let continuations = Array(eventContinuations.values)
        eventContinuations.removeAll()
        lock.unlock()
        for continuation in continuations { continuation.finish() }
    }


    @discardableResult
    public func start(port: UInt16 = DNSResolver.defaultPort,
                      address: String = DNSResolver.defaultAddress) throws -> UInt16 {
        lock.lock()
        guard !running else { lock.unlock(); throw DNSResolverError.alreadyRunning }
        lock.unlock()

        let isV6 = address.contains(":")
        let fd: Int32
        var boundLen: socklen_t = 0
        var assignedPort = port

        if isV6 {
            var v6 = sockaddr_in6()
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_port = port.bigEndian
            guard inet_pton(AF_INET6, address, &v6.sin6_addr) == 1 else {
                throw DNSResolverError.invalidAddress(address)
            }
            fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else { throw DNSResolverError.socketFailed(String(cString: strerror(errno))) }
            guard bindUDP(fd, &v6, socklen_t(MemoryLayout<sockaddr_in6>.size)) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            boundLen = socklen_t(MemoryLayout<sockaddr_in6>.size)
            var assigned = v6
            guard getsocknameUDP(fd, &assigned, &boundLen) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            assignedPort = UInt16(bigEndian: assigned.sin6_port)
        } else {
            var v4 = sockaddr_in()
            v4.sin_family = sa_family_t(AF_INET)
            v4.sin_port = port.bigEndian
            guard inet_pton(AF_INET, address, &v4.sin_addr) == 1 else {
                throw DNSResolverError.invalidAddress(address)
            }
            fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else { throw DNSResolverError.socketFailed(String(cString: strerror(errno))) }
            var reuse: Int32 = 1
            _ = withUnsafePointer(to: &reuse) { p in
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, p, socklen_t(MemoryLayout<Int32>.size))
            }
            guard bindUDP(fd, &v4, socklen_t(MemoryLayout<sockaddr_in>.size)) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            var assigned = v4
            guard getsocknameUDP(fd, &assigned, &boundLen) else {
                close(fd)
                throw DNSResolverError.bindFailed(String(cString: strerror(errno)))
            }
            assignedPort = UInt16(bigEndian: assigned.sin_port)
        }

        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var pipeFDs: [Int32] = [-1, -1]
        guard pipe(&pipeFDs) == 0 else {
            let reason = String(cString: strerror(errno))
            close(fd)
            throw DNSResolverError.socketFailed(reason)
        }
        let wakeRead = pipeFDs[0], wakeWrite = pipeFDs[1]

        let done = DispatchSemaphore(value: 0)
        lock.lock()
        if running {
            lock.unlock()
            close(fd); close(pipeFDs[0]); close(pipeFDs[1])
            throw DNSResolverError.alreadyRunning
        }
        socketFD = fd
        wakePipe = pipeFDs
        running = true
        boundPortValue = assignedPort
        socketGeneration += 1
        readerDone = done
        let generation = socketGeneration
        lock.unlock()

        Thread.detachNewThread { [weak self] in
            guard let self else {
                close(fd); close(wakeRead); close(wakeWrite)
                return
            }
            self.runReader(fd: fd, wake: wakeRead, generation: generation, done: done)
        }
        return assignedPort
    }

    public func stop() {
        lock.lock()
        guard running else { lock.unlock(); return }
        running = false
        let fd = socketFD
        let pipeFDs = wakePipe
        let done = readerDone
        socketGeneration += 1
        lock.unlock()

        if pipeFDs[1] >= 0 {
            var byte: UInt8 = 1
            _ = write(pipeFDs[1], &byte, 1)
        }
        let exited = done?.wait(timeout: .now() + 1.5) == .success
        lock.lock()
        if exited, socketFD == fd {
            close(fd)
            socketFD = -1
            for end in pipeFDs where end >= 0 { close(end) }
            wakePipe = [-1, -1]
        }
        lock.unlock()
    }


    public func resolve(_ query: Data) async -> ResolveOutcome { await resolve(query, parsed: nil) }

    func resolve(_ query: Data, parsed: Result<DNSPacket, any Error>?) async -> ResolveOutcome {
        guard query.count <= DNSWire.maxMessageBytes else {
            return emit(ResolvedQuery(outcome: .oversized(bytes: query.count)), response: nil)
        }
        guard beginInFlight() else {
            return emit(ResolvedQuery(outcome: .overloaded), response: nil)
        }
        defer { endInFlight() }

        let packet: DNSPacket
        do {
            packet = try parsed?.get() ?? DNSPacket.parse(query)
        } catch {
            return emit(ResolvedQuery(outcome: .malformed(reason: String(describing: error))), response: nil)
        }

        guard packet.isQuery, packet.questions.count == 1, let question = packet.question else {
            return emit(ResolvedQuery(id: packet.id, name: packet.question?.name, qtype: packet.question?.type,
                                      outcome: .ignored), response: nil)
        }

        let profile = activeProfile
        let decision = policy.evaluate(packet, activeProfile: profile)

        if case .forward = decision {
        } else {
            do {
                guard let answered = try DNSResponseBuilder.response(for: decision, to: packet) else {
                    return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                              decision: decision,
                                              outcome: .localAnswerFailed(reason: "builder declined a local decision")),
                                response: nil)
                }
                let bytes = Data(answered.bytes())
                return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                          decision: decision, outcome: Self.localOutcome(for: decision),
                                          responseBytes: bytes.count),
                            response: bytes)
            } catch {
                return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type,
                                          decision: decision,
                                          outcome: .localAnswerFailed(reason: String(describing: error))),
                            response: nil)
            }
        }

        let id = Data(query.prefix(2))
        if let cache, let key = cache.key(scope: cacheScope, query: query) {
            if let hit = cache.lookup(key, id: id) {
                return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type, decision: decision,
                                          outcome: .cached(upstream: hit.answeredBy, coalesced: false), responseBytes: hit.response.count),
                            response: hit.response)
            }
            let (result, joined) = await cache.coalesce(key) { [self] in await forwardWalk(query) }
            if joined, let reply = result.response {
                let own = Self.replacingID(reply, with: id)
                return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type, decision: decision,
                                          outcome: .cached(upstream: result.answeredBy, coalesced: true), responseBytes: own.count),
                            response: own)
            }
            return finish(result, packet: packet, question: question, decision: decision)
        }
        return finish(await forwardWalk(query), packet: packet, question: question, decision: decision)
    }

    private func finish(_ result: DNSForwardResult, packet: DNSPacket, question: DNSQuestion, decision: DNSFirewallDecision) -> ResolveOutcome {
        if let reply = result.response, let up = result.answeredBy {
            return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type, decision: decision,
                                      outcome: .forwarded(upstream: up), responseBytes: reply.count), response: reply)
        }
        return emit(ResolvedQuery(id: packet.id, name: question.name, qtype: question.type, decision: decision,
                                  outcome: .upstreamFailed(attempted: result.attempted)), response: nil)
    }

    private func forwardWalk(_ query: Data) async -> DNSForwardResult {
        var tried = Set<DNSUpstream>()
        var attempted: [DNSUpstream] = []
        let first = firstUpstream()
        var candidate = first
        while let up = candidate, !tried.contains(up) {
            tried.insert(up)
            attempted.append(up)
            do {
                let relayed = try await transport.send(query, to: up)
                recordSuccess(up, walkStartedAtPrimary: first == upstreams.primary)
                return DNSForwardResult(response: relayed, answeredBy: up, attempted: attempted)
            } catch {
                candidate = upstreams.next(after: up)
            }
        }
        return DNSForwardResult(response: nil, answeredBy: nil, attempted: attempted)
    }

    private static func replacingID(_ response: Data, with id: Data) -> Data {
        guard response.count >= 2, id.count == 2 else { return response }
        var bytes = [UInt8](response)
        bytes[0] = id[id.startIndex]; bytes[1] = id[id.startIndex + 1]
        return Data(bytes)
    }

    public func makeEventStream() -> AsyncStream<ResolvedQuery> {
        let id = UUID()
        return AsyncStream(bufferingPolicy: .bufferingNewest(256)) { continuation in
            lock.lock()
            eventContinuations[id] = continuation
            lock.unlock()
            continuation.onTermination = { [weak self] _ in
                guard let self else { return }
                self.lock.lock()
                self.eventContinuations[id] = nil
                self.lock.unlock()
            }
        }
    }


    private static func localOutcome(for decision: DNSFirewallDecision) -> ResolvedQuery.Outcome {
        switch decision {
        case .blocked(let matched, _): return .answeredBlocked(matched: matched)
        case .overridden: return .answeredOverride
        case .forward: return .localAnswerFailed(reason: "not a local decision")
        }
    }

    @discardableResult
    private func emit(_ event: ResolvedQuery, response: Data?) -> ResolveOutcome {
        lock.lock()
        let continuations = Array(eventContinuations.values)
        lock.unlock()
        for continuation in continuations { continuation.yield(event) }
        return ResolveOutcome(response: response, event: event)
    }

    private func firstUpstream() -> DNSUpstream? {
        lock.lock()
        defer { lock.unlock() }
        if let preferred = preferredUpstream,
           Date().timeIntervalSince(preferredSince) < Self.retryWindow(base: primaryRetryInterval, failedProbes: failedProbes) {
            return preferred
        }
        return upstreams.primary
    }

    private func recordSuccess(_ upstream: DNSUpstream, walkStartedAtPrimary: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if upstream == upstreams.primary {
            preferredUpstream = nil
            failedProbes = 0
        } else if preferredUpstream != upstream || walkStartedAtPrimary {
            if walkStartedAtPrimary { failedProbes = min(failedProbes + 1, Self.maxBackoffSteps) }
            preferredUpstream = upstream
            preferredSince = Date()
        }
    }

    private func beginInFlight() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard inFlight < maxInFlight else { return false }
        inFlight += 1
        return true
    }

    private func endInFlight() {
        lock.lock()
        inFlight -= 1
        lock.unlock()
    }

    private func bindUDP(_ fd: Int32, _ v4: inout sockaddr_in, _ len: socklen_t) -> Bool {
        withUnsafePointer(to: &v4) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, len) == 0
            }
        }
    }

    private func bindUDP(_ fd: Int32, _ v6: inout sockaddr_in6, _ len: socklen_t) -> Bool {
        withUnsafePointer(to: &v6) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, len) == 0
            }
        }
    }

    private func getsocknameUDP(_ fd: Int32, _ v4: inout sockaddr_in, _ len: inout socklen_t) -> Bool {
        withUnsafeMutablePointer(to: &v4) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len) == 0
            }
        }
    }

    private func getsocknameUDP(_ fd: Int32, _ v6: inout sockaddr_in6, _ len: inout socklen_t) -> Bool {
        withUnsafeMutablePointer(to: &v6) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(fd, sa, &len) == 0
            }
        }
    }

    private func runReader(fd: Int32, wake: Int32, generation: Int, done: DispatchSemaphore) {
        var buffer = [UInt8](repeating: 0, count: DNSWire.maxMessageBytes)
        loop: while true {
            lock.lock()
            let live = running && socketFD == fd && socketGeneration == generation
            lock.unlock()
            guard live else { break }

            var fds = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                       pollfd(fd: wake, events: Int16(POLLIN), revents: 0)]
            let ready = poll(&fds, 2, 1_000)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if fds[1].revents != 0 { break }
            if fds[0].revents & Int16(POLLERR | POLLHUP | POLLNVAL) != 0 && fds[0].revents & Int16(POLLIN) == 0 { break }
            guard fds[0].revents & Int16(POLLIN) != 0 else { continue }

            while true {
                var peer = sockaddr_storage()
                var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = buffer.withUnsafeMutableBytes { raw -> ssize_t in
                    withUnsafeMutablePointer(to: &peer) { pptr -> ssize_t in
                        pptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &peerLen)
                        }
                    }
                }
                if n > 0 {
                    let data = Data(buffer[0..<Int(n)])
                    let peerCopy = peer
                    let peerLenCopy = peerLen
                    Task { [weak self] in
                        guard let self else { return }
                        let outcome = await self.resolve(data)
                        if let response = outcome.response {
                            self.sendResponse(response, to: peerCopy, peerLen: peerLenCopy, on: fd, generation: generation)
                        }
                    }
                } else if n == 0 {
                    continue
                } else {
                    let code = errno
                    if code == EINTR { continue }
                    if code == EAGAIN || code == EWOULDBLOCK { break }
                    break loop
                }
            }
        }
        done.signal()
    }

    private func sendResponse(_ data: Data, to peer: sockaddr_storage, peerLen: socklen_t,
                              on fd: Int32, generation: Int) {
        lock.lock()
        defer { lock.unlock() }
        guard running && socketFD == fd && socketGeneration == generation else { return }
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            withUnsafePointer(to: peer) { pptr in
                pptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(fd, base, raw.count, 0, sa, peerLen)
                }
            }
        }
    }
}
