import ENGFRust
import Foundation

public struct RecentUDPPeers: Sendable {
    private final class Table: @unchecked Sendable {
        let peers: OpaquePointer
        init(_ peers: OpaquePointer) { self.peers = peers }
        deinit { engf_udp_peers_free(peers) }
    }

    private var table: Table
    public let lifetime: TimeInterval
    public let capacity: Int

    public init(lifetime: TimeInterval = 300, capacity: Int = 8192) {
        self.lifetime = lifetime
        self.capacity = max(1, capacity)
        table = Table(engf_udp_peers_new(lifetime, self.capacity))
    }

    public var count: Int { engf_udp_peers_count(table.peers) }

    private mutating func ownTable() {
        if !isKnownUniquelyReferenced(&table), let copy = engf_udp_peers_copy(table.peers) { table = Table(copy) }
    }

    public mutating func recordSent(pid: Int32, ip: String, port: UInt16, at now: Date) {
        ownTable()
        var ip = ip
        ip.withUTF8 { engf_udp_peers_note(table.peers, pid, $0.baseAddress, $0.count, port, now.timeIntervalSinceReferenceDate) }
    }

    public func isReply(pid: Int32, from ip: String, port: UInt16, at now: Date) -> Bool {
        var ip = ip
        return ip.withUTF8 { engf_udp_peers_is_reply(table.peers, pid, $0.baseAddress, $0.count, port, now.timeIntervalSinceReferenceDate) }
    }

    public mutating func prune(at now: Date) {
        ownTable()
        engf_udp_peers_prune(table.peers, now.timeIntervalSinceReferenceDate)
    }
}
