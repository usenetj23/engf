import Foundation
import Network

public struct DNSBenchmarkResult: Sendable, Equatable, Identifiable {
    public let candidate: DNSBenchmarkCandidate
    public let cached: LatencySummary
    public let uncached: LatencySummary
    public let connect: LatencySummary?
    public var id: String { candidate.id }

    public init(candidate: DNSBenchmarkCandidate, cached: LatencySummary, uncached: LatencySummary, connect: LatencySummary?) {
        self.candidate = candidate
        self.cached = cached
        self.uncached = uncached
        self.connect = connect
    }

    public var failures: Int { cached.failures + uncached.failures }
    public var attempts: Int { cached.attempts + uncached.attempts }

    public var sortMedian: Double { uncached.median ?? cached.median ?? .infinity }
    public var sortCachedMedian: Double { cached.median ?? .infinity }
    public var sortWorst: Double { uncached.worst ?? .infinity }
    public var sortJitter: Double { uncached.jitter ?? .infinity }
    public var sortConnect: Double { connect?.median ?? .infinity }
}

public protocol DNSBenchmarkConnector: Sendable {
    func connectTime(to address: IPAddress, port: UInt16) async -> Double?
}

public struct NetworkBenchmarkConnector: DNSBenchmarkConnector {
    private let timeout: TimeInterval

    public init(timeout: TimeInterval = 3) { self.timeout = timeout }

    public func connectTime(to address: IPAddress, port: UInt16) async -> Double? {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let host = NWEndpoint.Host(address.description)
        let connection = NWConnection(host: host, port: nwPort, using: .tcp)
        let queue = DispatchQueue(label: "io.github.usenetj23.engf.benchmark.connect")
        let start = ContinuousClock.now
        let timeout = self.timeout
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Double?, Never>) in
                let box = ConnectResult(continuation)
                queue.asyncAfter(deadline: .now() + timeout) { box.finish(nil); connection.cancel() }
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        box.finish(start.duration(to: .now).milliseconds)
                        connection.cancel()
                    case .failed, .cancelled:
                        box.finish(nil)
                    default:
                        break
                    }
                }
                connection.start(queue: queue)
            }
        } onCancel: { connection.cancel() }
    }
}

private final class ConnectResult: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Double?, Never>?

    init(_ continuation: CheckedContinuation<Double?, Never>) { self.continuation = continuation }

    func finish(_ value: Double?) {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}

extension Duration {
    var milliseconds: Double {
        Double(components.seconds) * 1000 + Double(components.attoseconds) / 1e15
    }
}

public struct DNSBenchmark: Sendable {
    private let transport: any DNSQueryTransport
    private let connector: (any DNSBenchmarkConnector)?
    private let label: @Sendable () -> String
    private let identifier: @Sendable () -> UInt16

    public init(transport: any DNSQueryTransport = NetworkDNSQueryTransport(plainTimeout: 2, dotTimeout: 3, dohTimeout: 4),
                connector: (any DNSBenchmarkConnector)? = nil,
                label: @escaping @Sendable () -> String = DNSBenchmarkPlan.randomLabel,
                identifier: @escaping @Sendable () -> UInt16 = { UInt16.random(in: .min ... .max) }) {
        self.transport = transport
        self.connector = connector
        self.label = label
        self.identifier = identifier
    }

    public static let maxConcurrent = 4

    public func run(_ candidates: [DNSBenchmarkCandidate],
                    progress: @escaping @Sendable (DNSBenchmarkResult) -> Void = { _ in }) async -> [DNSBenchmarkResult] {
        await withTaskGroup(of: (Int, DNSBenchmarkResult).self) { group in
            var results: [Int: DNSBenchmarkResult] = [:]
            var next = 0
            func startNext() {
                guard next < candidates.count else { return }
                let index = next, candidate = candidates[next]
                next += 1
                group.addTask { (index, await measure(candidate)) }
            }
            for _ in 0..<min(Self.maxConcurrent, candidates.count) { startNext() }
            while let (index, result) = await group.next() {
                results[index] = result
                progress(result)
                if !Task.isCancelled { startNext() }
            }
            return candidates.indices.compactMap { results[$0] }
        }
    }

    public func measure(_ candidate: DNSBenchmarkCandidate) async -> DNSBenchmarkResult {
        var cached = LatencySummary.empty
        var uncached = LatencySummary.empty
        var addresses: [IPAddress] = []
        var consecutiveFailures = 0
        for step in DNSBenchmarkPlan.steps(label: label) {
            if Task.isCancelled { break }
            let gaveUp = consecutiveFailures >= DNSBenchmarkPlan.giveUpAfter
            let outcome = gaveUp ? nil : await ask(step.name, of: candidate.upstream)
            consecutiveFailures = outcome == nil ? consecutiveFailures + 1 : 0
            switch step.kind {
            case .warmUp:
                if let address = outcome?.address, !addresses.contains(address) { addresses.append(address) }
            case .cached:
                cached = outcome.map { cached.adding(sample: $0.milliseconds) } ?? cached.addingFailure()
            case .uncached:
                uncached = outcome.map { uncached.adding(sample: $0.milliseconds) } ?? uncached.addingFailure()
            }
        }
        var connect: LatencySummary?
        if let connector, !Task.isCancelled {
            var summary = LatencySummary.empty
            for address in addresses where !Task.isCancelled {
                if let time = await connector.connectTime(to: address, port: DNSBenchmarkPlan.connectPort) {
                    summary = summary.adding(sample: time)
                } else {
                    summary = summary.addingFailure()
                }
            }
            connect = summary
        }
        return DNSBenchmarkResult(candidate: candidate, cached: cached, uncached: uncached, connect: connect)
    }

    private struct Outcome {
        let milliseconds: Double
        let address: IPAddress?
    }

    private func ask(_ name: String, of upstream: DNSUpstream) async -> Outcome? {
        let id = identifier()
        guard let query = Self.query(id: id, name: name) else { return nil }
        let start = ContinuousClock.now
        guard let reply = try? await transport.send(query, to: upstream) else { return nil }
        let elapsed = start.duration(to: .now).milliseconds
        guard let packet = try? DNSPacket.parse(reply), packet.id == id, packet.isResponse,
              packet.responseCode == .noError || packet.responseCode == .notExistent else { return nil }
        return Outcome(milliseconds: elapsed, address: packet.records.lazy.compactMap { $0.type == .a ? $0.address : nil }.first)
    }

    static func query(id: UInt16, name: String) -> Data? {
        guard let packet = try? DNSPacket(id: id, flags: 0x0100, questions: [DNSQuestion(name: name, type: .a)]) else { return nil }
        return Data(packet.bytes())
    }
}
