import ENGFRust
import Foundation

public final class FlowLedger: @unchecked Sendable {
    public enum Step: Sendable, Equatable {
        case pass(Int)
        case linger(Int)
        case letGo
    }

    private let ledger: OpaquePointer

    public init(closedLimit: Int) {
        ledger = engf_flow_ledger_new(max(1, closedLimit))
    }

    deinit { engf_flow_ledger_free(ledger) }

    public var countedFlows: Int { engf_flow_ledger_counted(ledger) }

    public func start(_ id: UUID, now: TimeInterval, outbound: Bool) {
        let (high, low) = FlowTable.halves(id)
        engf_flow_ledger_start(ledger, high, low, now, outbound)
    }

    public func counts(_ id: UUID, outbound: Bool) -> Bool {
        let (high, low) = FlowTable.halves(id)
        return engf_flow_ledger_counts(ledger, high, low, outbound)
    }

    public func pass(_ id: UUID, offset: Int, count: Int, outbound: Bool, now: TimeInterval, sniffing: Bool, inspecting: Bool) -> Step {
        let (high, low) = FlowTable.halves(id)
        var lingers = false
        let bytes = engf_flow_ledger_pass(ledger, high, low, Int64(offset), Int64(count), outbound, now, sniffing, inspecting, &lingers)
        guard bytes >= 0 else { return .letGo }
        let passed = Int(clamping: bytes)
        return lingers ? .linger(passed) : .pass(passed)
    }

    public func report(_ id: UUID, totalIn: UInt64, totalOut: UInt64, closing: Bool, counts: Bool) -> (received: UInt64, sent: UInt64) {
        let (high, low) = FlowTable.halves(id)
        var added = [UInt64](repeating: 0, count: 2)
        added.withUnsafeMutableBufferPointer { engf_flow_ledger_report(ledger, high, low, totalIn, totalOut, closing, counts, $0.baseAddress) }
        return (added[0], added[1])
    }

    public func close(_ id: UUID, now: TimeInterval) -> Bool {
        let (high, low) = FlowTable.halves(id)
        return engf_flow_ledger_close(ledger, high, low, now) > 0
    }

    public func prune(now: TimeInterval) -> [UUID] {
        let capacity = engf_flow_ledger_closed(ledger)
        guard capacity > 0 else { return [] }
        var pairs = [UInt64](repeating: 0, count: capacity * 2)
        let forgotten = pairs.withUnsafeMutableBufferPointer { engf_flow_ledger_prune(ledger, now, $0.baseAddress, capacity) }
        return (0..<min(forgotten, capacity)).map { FlowTable.uuid(high: pairs[$0 * 2], low: pairs[$0 * 2 + 1]) }
    }

    public func forget(_ id: UUID) {
        let (high, low) = FlowTable.halves(id)
        engf_flow_ledger_forget(ledger, high, low)
    }
}
