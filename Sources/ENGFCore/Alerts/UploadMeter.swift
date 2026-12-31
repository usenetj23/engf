import ENGFRust
import Foundation

public final class UploadMeter {
    public static let window: TimeInterval = 3600

    private let uploads = engf_uploads_new()

    public init() {}

    deinit { engf_uploads_free(uploads) }

    public func begin(with saved: [Connection], now: Date) {
        let rows = RuleWire.written { $0.list(saved.filter { $0.direction == .outgoing }) { $0.sent($1, key: ConnectionKey.of($1.id), place: 0) } }
        engf_uploads_begin(uploads, rows.bytes, rows.bytes.count, now.timeIntervalSinceReferenceDate)
    }

    public func observe(_ connections: ConnectionList, now: Date) -> [String: UInt64] {
        var rows = RuleWire(reserving: 4 + connections.count * 36)
        let outgoing = zip(connections.indices, connections.keys).filter { connections[$0.0].direction == .outgoing }
        rows.list(outgoing) { $0.sent(connections[$1.0], key: $1.1, place: UInt32($1.0 - connections.startIndex)) }
        guard let answer = engf_uploads_observe(uploads, rows.bytes, rows.bytes.count, now.timeIntervalSinceReferenceDate) else { return [:] }
        var read = PcapBlock(answer)
        let sent = read.list { (place: Int($0.number(UInt32.self)), bytes: $0.number(UInt64.self)) }
        return sent.reduce(into: [:]) { $0[connections[connections.startIndex + $1.place].id] = $1.bytes }
    }

    public func forgetConnections(_ ids: [String]?) {
        if let ids { let keys = ids.map(ConnectionKey.of); engf_uploads_forget(uploads, keys, keys.count) } else { engf_uploads_forget(uploads, nil, 0) }
    }

    public var connectionCount: Int { engf_uploads_count(uploads) }
}

private extension RuleWire {
    mutating func sent(_ c: Connection, key: UInt64, place: UInt32) {
        number(place); number(key); number(c.bytesSent); time(c.firstSeen); time(c.lastSeen)
    }
}
