import ENGFRust
import Foundation

public final class HeldAlerts: @unchecked Sendable {
    public enum Answer: Sendable, Equatable {
        case ignored
        case allow
        case deny
    }

    public enum Expiry: UInt8, Sendable, Equatable {
        case unansweredAllow = 1
        case unansweredDeny = 2
        case noAppAllow = 3
        case noAppDeny = 4

        public var allows: Bool { self == .unansweredAllow || self == .noAppAllow }
    }

    private static let dueBatch = 256
    private let table: OpaquePointer

    public init(capacity: Int) {
        table = engf_held_alerts_new(max(0, capacity))
    }

    deinit { engf_held_alerts_free(table) }

    public var count: Int { engf_held_alerts_count(table) }

    public func hold(_ id: UUID, now: TimeInterval, wait: TimeInterval, requiresAllow: Bool, suspect: UUID? = nil) -> Bool {
        let (high, low) = FlowTable.halves(id)
        let (suspectHigh, suspectLow) = suspect.map(FlowTable.halves) ?? (0, 0)
        return engf_held_alerts_hold(table, high, low, now, wait, requiresAllow, suspect != nil, suspectHigh, suspectLow)
    }

    public func answer(_ id: UUID, allow: Bool, origin: AlertDecision.Origin?) -> Answer {
        let (high, low) = FlowTable.halves(id)
        switch engf_held_alerts_answer(table, high, low, allow, origin.map(Self.code) ?? .max) {
        case 1: return .allow
        case 2: return .deny
        default: return .ignored
        }
    }

    public func suspect(of id: UUID) -> UUID? {
        let (high, low) = FlowTable.halves(id)
        var halves = [UInt64](repeating: 0, count: 2)
        let found = halves.withUnsafeMutableBufferPointer { engf_held_alerts_suspect(table, high, low, $0.baseAddress) }
        return found ? FlowTable.uuid(high: halves[0], low: halves[1]) : nil
    }

    @discardableResult
    public func release(_ id: UUID) -> Bool {
        let (high, low) = FlowTable.halves(id)
        return engf_held_alerts_release(table, high, low)
    }

    public func appConnected(_ connected: Bool, now: TimeInterval) {
        engf_held_alerts_app(table, connected, now)
    }

    public func due(now: TimeInterval, allowUnanswered: Bool) -> [(id: UUID, expiry: Expiry)] {
        var ended: [(id: UUID, expiry: Expiry)] = []
        while true {
            var ids = [UInt64](repeating: 0, count: Self.dueBatch * 2)
            var kinds = [UInt8](repeating: 0, count: Self.dueBatch)
            let written = ids.withUnsafeMutableBufferPointer { idBuffer in
                kinds.withUnsafeMutableBufferPointer { kindBuffer in
                    engf_held_alerts_due(table, now, allowUnanswered, idBuffer.baseAddress, kindBuffer.baseAddress, Self.dueBatch)
                }
            }
            for i in 0..<min(written, Self.dueBatch) {
                guard let expiry = Expiry(rawValue: kinds[i]) else { continue }
                ended.append((FlowTable.uuid(high: ids[i * 2], low: ids[i * 2 + 1]), expiry))
            }
            if written < Self.dueBatch { return ended }
        }
    }

    static func code(_ origin: AlertDecision.Origin) -> UInt8 {
        switch origin {
        case .user: 0
        case .alertsOff: 1
        case .queueFull: 2
        case .firstStart: 3
        case .watched: 4
        }
    }
}
