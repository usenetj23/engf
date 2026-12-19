struct NettopLedger {
    struct Entry {
        var connectionID: String?
        var bytesIn: UInt64 = 0
        var bytesOut: UInt64 = 0
        var waits = 0
        var predatesWatching = false
    }

    private(set) var entries: [String: Entry] = [:]
    private var sharing: [String: Int] = [:]
    private(set) var isFirstSample = true

    var openConnections: Dictionary<String, Int>.Keys { sharing.keys }

    mutating func entry(_ key: String, for socket: SocketSample) -> (entry: Entry, isNew: Bool) {
        if let known = entries[key] { return (known, false) }
        guard isFirstSample else { return (Entry(), true) }
        return (Entry(bytesIn: socket.bytesIn, bytesOut: socket.bytesOut, predatesWatching: true), true)
    }

    mutating func wait(_ key: String, _ entry: Entry) {
        var entry = entry
        entry.waits += 1
        entries[key] = entry
    }

    mutating func attach(_ connectionID: String, to entry: inout Entry) {
        entry.connectionID = connectionID
        sharing[connectionID, default: 0] += 1
    }

    mutating func count(_ key: String, _ entry: Entry, socket: SocketSample, isNew: Bool) -> (in: UInt64, out: UInt64) {
        var entry = entry
        let counts = !(isNew && isFirstSample)
        let moved = (in: counts && socket.bytesIn >= entry.bytesIn ? socket.bytesIn - entry.bytesIn : 0,
                     out: counts && socket.bytesOut >= entry.bytesOut ? socket.bytesOut - entry.bytesOut : 0)
        entry.bytesIn = socket.bytesIn
        entry.bytesOut = socket.bytesOut
        entries[key] = entry
        return moved
    }

    mutating func endSample(keeping shown: Set<String>) -> [String] {
        var closed: [String] = []
        for (key, entry) in entries where !shown.contains(key) {
            entries[key] = nil
            guard let id = entry.connectionID else { continue }
            let left = (sharing[id] ?? 1) - 1
            sharing[id] = left > 0 ? left : nil
            if left <= 0 { closed.append(id) }
        }
        isFirstSample = false
        return closed
    }

    mutating func countFromHere() { isFirstSample = true }

    mutating func reset() {
        entries.removeAll()
        sharing.removeAll()
        isFirstSample = true
    }

    static func merged(_ sockets: [SocketSample]) -> [SocketSample] {
        var order: [String] = [], byKey: [String: SocketSample] = [:]
        for socket in sockets {
            let key = socket.key
            guard var sum = byKey[key] else {
                byKey[key] = socket
                order.append(key)
                continue
            }
            sum.bytesIn += socket.bytesIn
            sum.bytesOut += socket.bytesOut
            byKey[key] = sum
        }
        return order.compactMap { byKey[$0] }
    }
}
