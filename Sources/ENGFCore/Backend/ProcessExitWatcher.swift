import Foundation

public final class ProcessExitWatcher: @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "io.github.usenetj23.engf.process-exit")
    private var sources: [Int32: (key: String, source: DispatchSourceProcess, watch: UInt64)] = [:]
    private var watches: UInt64 = 0
    private let onExit: @Sendable (String) -> Void

    public init(onExit: @escaping @Sendable (String) -> Void) {
        self.onExit = onExit
    }

    deinit { stopAll() }

    public func watch(pid: Int32, key: String) {
        guard pid > 0 else { return }
        let added: (source: DispatchSourceProcess, watch: UInt64)? = lock.withLock {
            if let current = sources[pid] {
                if current.key == key { return nil }
                current.source.cancel()
            }
            watches += 1
            let watch = watches
            let source = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: queue)
            source.setEventHandler { [weak self] in self?.exited(pid, watch: watch) }
            sources[pid] = (key, source, watch)
            return (source, watch)
        }
        guard let added else { return }
        added.source.resume()
        if !AppIdentityResolver.isRunning(pid: pid) { queue.async { [weak self] in self?.exited(pid, watch: added.watch) } }
    }

    public var watchedCount: Int { lock.withLock { sources.count } }

    func currentWatch(of pid: Int32) -> UInt64? { lock.withLock { sources[pid]?.watch } }

    public func stopAll() {
        let all = lock.withLock { () -> [DispatchSourceProcess] in
            defer { sources.removeAll() }
            return sources.values.map(\.source)
        }
        all.forEach { $0.cancel() }
    }

    func exited(_ pid: Int32, watch: UInt64) {
        let finished: String? = lock.withLock {
            guard let current = sources[pid], current.watch == watch else { return nil }
            let entry = sources.removeValue(forKey: pid) ?? current
            entry.source.cancel()
            return sources.values.contains { $0.key == entry.key } ? nil : entry.key
        }
        if let finished { onExit(finished) }
    }
}
