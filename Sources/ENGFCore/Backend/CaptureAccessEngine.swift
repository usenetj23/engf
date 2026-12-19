import Foundation

public struct CaptureAccessEvent: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var process: CaptureProcess
    public var decision: CaptureAccessDecision
    public var reason: CaptureAccessReason
    public var enforced: Bool
    public var at: Date

    public init(id: UUID = UUID(), process: CaptureProcess, decision: CaptureAccessDecision, reason: CaptureAccessReason, enforced: Bool, at: Date) {
        self.id = id; self.process = process; self.decision = decision; self.reason = reason; self.enforced = enforced; self.at = at
    }
}

public final class CaptureAccessEngine: @unchecked Sendable {
    public static let noticeInterval: TimeInterval = 60
    public static let dedupCapacity = FilterLimits.captureAccessDedup
    public static let queueCapacity = FilterLimits.captureAccessQueue

    private let lock = NSLock()
    private var config: CaptureAccessConfig
    private var lastNotice: [String: Date] = [:]
    private var queue: [CaptureAccessEvent] = []
    private var dropped = 0

    public init(config: CaptureAccessConfig) { self.config = config }

    public func update(_ newConfig: CaptureAccessConfig) { lock.withLock { config = newConfig } }
    public var currentConfig: CaptureAccessConfig { lock.withLock { config } }

    public func decide(_ process: CaptureProcess, at now: Date = Date()) -> CaptureAccessDecision {
        lock.withLock {
            let verdict = CaptureAccessPolicy.evaluate(process, config: config)
            if verdict.isNotable { record(process, verdict, now) }
            return verdict.decision
        }
    }

    public var droppedEvents: Int { lock.withLock { dropped } }

    public func drainEvents() -> [CaptureAccessEvent] {
        lock.withLock { defer { queue.removeAll(keepingCapacity: true) }; return queue }
    }

    private func record(_ process: CaptureProcess, _ verdict: CaptureAccessVerdict, _ now: Date) {
        let key = process.key
        if let last = lastNotice[key], now.timeIntervalSince(last) < Self.noticeInterval { return }
        if lastNotice.count >= Self.dedupCapacity {
            lastNotice = lastNotice.filter { now.timeIntervalSince($0.value) < Self.noticeInterval }
            if lastNotice.count >= Self.dedupCapacity { lastNotice.removeAll() }
        }
        lastNotice[key] = now
        if queue.count >= Self.queueCapacity {
            let excess = queue.count - Self.queueCapacity * 3 / 4
            queue.removeFirst(excess)
            dropped &+= excess
        }
        queue.append(CaptureAccessEvent(process: process.reported, decision: verdict.decision, reason: verdict.reason,
                                        enforced: !verdict.wouldDeny, at: now))
    }
}
