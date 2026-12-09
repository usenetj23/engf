import Foundation

public struct RecentUDPPeers: Sendable {
    private struct Key: Hashable {
        var pid: Int32
        var ip: IPAddress
        var port: UInt16
    }

    private var lastSent: [Key: Date] = [:]
    private var order: [(key: Key, at: Date)] = []
    private var head = 0
    public let lifetime: TimeInterval
    public let capacity: Int

    public init(lifetime: TimeInterval = 300, capacity: Int = 8192) {
        self.lifetime = lifetime
        self.capacity = max(1, capacity)
    }

    public var count: Int { lastSent.count }

    public mutating func recordSent(pid: Int32, ip: String, port: UInt16, at now: Date) {
        guard let address = IPAddress(ip) else { return }
        let key = Key(pid: pid, ip: address, port: port)
        lastSent[key] = now
        order.append((key, now))
        while head < order.count, lastSent.count > capacity || now.timeIntervalSince(order[head].at) > lifetime {
            let oldest = order[head]
            head += 1
            if lastSent[oldest.key] == oldest.at { lastSent[oldest.key] = nil }
        }
        compact()
    }

    public func isReply(pid: Int32, from ip: String, port: UInt16, at now: Date) -> Bool {
        guard let address = IPAddress(ip), let sent = lastSent[Key(pid: pid, ip: address, port: port)] else { return false }
        return now.timeIntervalSince(sent) <= lifetime
    }

    public mutating func prune(at now: Date) {
        lastSent = lastSent.filter { now.timeIntervalSince($0.value) <= lifetime }
        order = lastSent.map { ($0.key, $0.value) }.sorted { $0.at < $1.at }
        head = 0
    }

    private mutating func compact() {
        guard head > 1024 || order.count - head > 4 * max(capacity, 256) else { return }
        if order.count - head > 4 * max(capacity, 256) {
            order = order[head...].filter { lastSent[$0.key] == $0.at }
        } else {
            order.removeFirst(head)
        }
        head = 0
    }
}
