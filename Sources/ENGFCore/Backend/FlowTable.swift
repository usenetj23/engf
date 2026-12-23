import ENGFRust
import Foundation

public final class FlowTable: @unchecked Sendable {
    public static let idleAge: TimeInterval = 600
    private static let evictionBatch = 512

    private let table: OpaquePointer

    public init(capacity: Int, idleAge: TimeInterval = FlowTable.idleAge) {
        table = engf_flow_table_new(max(1, capacity), idleAge)
    }

    deinit { engf_flow_table_free(table) }

    public var count: Int { engf_flow_table_count(table) }
    public var overCapacity: Int { engf_flow_table_over_capacity(table) }

    public func heard(_ id: UUID, now: TimeInterval) -> [UUID] {
        let (high, low) = Self.halves(id)
        guard engf_flow_table_heard(table, high, low, now) > 0 else { return [] }
        var evicted: [UUID] = []
        while true {
            let batch = Self.read(capacity: Self.evictionBatch) { engf_flow_table_take_evicted(table, $0, $1) }
            evicted += batch
            if batch.count < Self.evictionBatch { return evicted }
        }
    }

    public func cut(_ id: UUID) {
        let (high, low) = Self.halves(id)
        engf_flow_table_cut(table, high, low)
    }

    public func forget(_ id: UUID) {
        let (high, low) = Self.halves(id)
        engf_flow_table_forget(table, high, low)
    }

    private static func read(capacity: Int, _ fill: (UnsafeMutablePointer<UInt64>?, Int) -> Int) -> [UUID] {
        var pairs = [UInt64](repeating: 0, count: capacity * 2)
        let written = pairs.withUnsafeMutableBufferPointer { fill($0.baseAddress, capacity) }
        return (0..<min(written, capacity)).map { uuid(high: pairs[$0 * 2], low: pairs[$0 * 2 + 1]) }
    }

    static func halves(_ id: UUID) -> (UInt64, UInt64) {
        withUnsafeBytes(of: id.uuid) { bytes in
            (bytes.prefix(8).reduce(0) { $0 << 8 | UInt64($1) }, bytes.suffix(8).reduce(0) { $0 << 8 | UInt64($1) })
        }
    }

    static func uuid(high: UInt64, low: UInt64) -> UUID {
        var bytes = [UInt8](repeating: 0, count: 16)
        for i in 0..<8 {
            bytes[i] = UInt8(truncatingIfNeeded: high >> (56 - 8 * i))
            bytes[8 + i] = UInt8(truncatingIfNeeded: low >> (56 - 8 * i))
        }
        return bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
    }
}
