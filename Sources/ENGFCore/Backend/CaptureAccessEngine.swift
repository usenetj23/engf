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
    public static let queueCapacity = FilterLimits.captureAccessQueue

    private let lock = NSLock()
    private var policy: AccessPolicy
    private let recent = RecentReports(interval: noticeInterval)
    private var queue: [CaptureAccessEvent] = []
    private var dropped = 0

    public init(config: CaptureAccessConfig) { policy = AccessPolicy(config) }

    public func update(_ newConfig: CaptureAccessConfig) {
        let policy = AccessPolicy(newConfig)
        lock.withLock { self.policy = policy }
    }
    public var currentConfig: CaptureAccessConfig { lock.withLock { policy.config } }

    public func decide(_ process: CaptureProcess, at now: Date = Date()) -> CaptureAccessDecision {
        lock.withLock {
            let verdict = policy.capture(process)
            if verdict.isNotable { record(process, verdict, now) }
            return verdict.decision
        }
    }

    public func hangsOnProof(_ process: CaptureProcess) -> Bool { lock.withLock { process.hangsOnProof { policy.capture($0) } } }

    public func hangsOnProof(_ process: CaptureProcess, responsible: UncheckedNames) -> Bool {
        lock.withLock {
            let answers = [responsible.program, responsible.named].map { other in
                var process = process
                process.responsibility = .other(other)
                return policy.capture(process)
            }
            return answers[0] != answers[1]
        }
    }

    public func needsResponsible(_ process: CaptureProcess) -> Bool {
        guard process.responsibility == .unknown else { return false }
        return lock.withLock { policy.capture(process).reason == .untrustedLauncher }
    }

    public var droppedEvents: Int { lock.withLock { dropped } }

    public func drainEvents() -> [CaptureAccessEvent] {
        lock.withLock { defer { queue.removeAll(keepingCapacity: true) }; return queue }
    }

    private func record(_ process: CaptureProcess, _ verdict: CaptureAccessVerdict, _ now: Date) {
        guard recent.isDue(process.key, at: now) else { return }
        if queue.count >= Self.queueCapacity {
            let excess = queue.count - Self.queueCapacity * 3 / 4
            queue.removeFirst(excess)
            dropped &+= excess
        }
        queue.append(CaptureAccessEvent(process: process.reported, decision: verdict.decision, reason: verdict.reason,
                                        enforced: !verdict.wouldDeny, at: now))
    }
}
