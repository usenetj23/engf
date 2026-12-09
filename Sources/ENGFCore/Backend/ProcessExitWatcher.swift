import Foundation

public final class ProcessExitWatcher: @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "io.github.usenetj23.engf.process-exit")
    private var sources: [Int32: (key: String, source: DispatchSourceProcess)] = [:]
    private let onExit: @Sendable (String) -> Void

    public init(onExit: @escaping @Sendable (String) -> Void) {
        self.onExit = onExit
    }

    deinit { stopAll() }

    public func watch(pid: Int32, key: String) {
        guard pid > 0 else { return }
        let added: DispatchSourceProcess? = lock.withLock {
            if let current = sources[pid] {
                if current.key == key { return nil }
                current.source.cancel()
            }
            let source = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: queue)
            source.setEventHandler { [weak self] in self?.exited(pid) }
            sources[pid] = (key, source)
            return source
        }
        guard let added else { return }
        added.resume()
        if !AppIdentityResolver.isRunning(pid: pid) { queue.async { [weak self] in self?.exited(pid) } }
    }

    public var watchedCount: Int { lock.withLock { sources.count } }

    public func stopAll() {
        let all = lock.withLock { () -> [DispatchSourceProcess] in
            defer { sources.removeAll() }
            return sources.values.map(\.source)
        }
        all.forEach { $0.cancel() }
    }

    private func exited(_ pid: Int32) {
        let finished: String? = lock.withLock {
            guard let entry = sources.removeValue(forKey: pid) else { return nil }
            entry.source.cancel()
            return sources.values.contains { $0.key == entry.key } ? nil : entry.key
        }
        if let finished { onExit(finished) }
    }
}
