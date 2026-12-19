import Foundation

public final class CaptureProcessTable: @unchecked Sendable {
    public static let capacity = 16_384
    static let evictionBatch = 1_024

    private struct Entry {
        var version: Int32
        var program: CaptureResponsible
        var sequence: UInt64
    }

    private struct Vouched {
        var version: Int32?
        var program: CaptureResponsible
    }

    private let lock = NSLock()
    private var entries: [Int32: Entry] = [:]
    private var vouched: [Int32: Vouched] = [:]
    private var sequence: UInt64 = 0

    public init() {}

    public func executed(pid: Int32, version: Int32, as program: CaptureResponsible) {
        lock.withLock { store(pid: pid, version: version, program: program) }
    }

    public func forked(child: Int32, childVersion: Int32, parent: Int32, parentVersion: Int32) {
        lock.withLock {
            guard let program = find(pid: parent, version: parentVersion) else {
                entries[child] = nil
                return
            }
            store(pid: child, version: childVersion, program: program)
        }
    }

    public func exited(pid: Int32, version: Int32) {
        lock.withLock {
            if let entry = entries[pid], entry.version == version { entries[pid] = nil }
            if let vouch = vouched[pid], vouch.version == nil || vouch.version == version { vouched[pid] = nil }
        }
    }

    public func vouch(pid: Int32, as program: CaptureResponsible) {
        lock.withLock { vouched[pid] = Vouched(version: entries[pid]?.version, program: program) }
    }

    public func forget(pid: Int32) { lock.withLock { _ = vouched.removeValue(forKey: pid) } }

    public func lookup(pid: Int32, version: Int32) -> CaptureResponsible? {
        lock.withLock { find(pid: pid, version: version) }
    }

    public var count: Int { lock.withLock { entries.count } }

    private func find(pid: Int32, version: Int32) -> CaptureResponsible? {
        if let vouch = vouched[pid], vouch.version == nil || vouch.version == version { return vouch.program }
        guard let entry = entries[pid], entry.version == version else { return nil }
        return entry.program
    }

    private func store(pid: Int32, version: Int32, program: CaptureResponsible) {
        if entries[pid] == nil, entries.count >= Self.capacity { evictOldest() }
        sequence &+= 1
        entries[pid] = Entry(version: version, program: program, sequence: sequence)
    }

    private func evictOldest() {
        let oldest = entries.sorted { $0.value.sequence < $1.value.sequence }.prefix(Self.evictionBatch).map(\.key)
        for pid in oldest { entries[pid] = nil }
    }
}
