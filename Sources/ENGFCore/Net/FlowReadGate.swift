import Foundation
import os

public final class FlowReadGate: @unchecked Sendable {
    public static let usualLimit = 256

    public final class Total: @unchecked Sendable {
        public static let usualLimit = 1_024

        private struct Weak { weak var total: Total? }
        private static let known = OSAllocatedUnfairLock(initialState: [Int32: Weak]())

        public static func of(pid: Int32) -> Total {
            known.withLock { known in
                if let total = known[pid]?.total { return total }
                if known.count >= 256 { known = known.filter { $0.value.total != nil } }
                let total = Total(limit: usualLimit)
                known[pid] = Weak(total: total)
                return total
            }
        }

        private let limit: Int
        private let lock = NSLock()
        private var outstanding = 0
        private var waiting: [@Sendable () -> Void] = []

        public init(limit: Int) { self.limit = max(1, limit) }

        func begin() { lock.withLock { outstanding += 1 } }

        func end() {
            let next = lock.withLock { () -> [@Sendable () -> Void] in
                outstanding -= 1
                guard outstanding < limit, !waiting.isEmpty else { return [] }
                let count = outstanding == 0 ? waiting.count : 1
                defer { waiting.removeFirst(count) }
                return Array(waiting.prefix(count))
            }
            for read in next { read() }
        }

        func whenThereIsRoom(_ read: @escaping @Sendable () -> Void) {
            let isNow = lock.withLock { () -> Bool in
                if outstanding < limit { return true }
                waiting.append(read)
                return false
            }
            if isNow { read() }
        }
    }

    private let limit: Int, total: Total
    private let lock = NSLock()
    private var outstanding = 0
    private var waiting: (@Sendable () -> Void)?

    public init(limit: Int = usualLimit, total: Total) { self.limit = max(1, limit); self.total = total }

    public func begin() {
        total.begin()
        lock.withLock { outstanding += 1 }
    }

    public func end() {
        total.end()
        let next = lock.withLock { () -> (@Sendable () -> Void)? in
            outstanding -= 1
            guard outstanding < limit else { return nil }
            defer { waiting = nil }
            return waiting
        }
        if let next { total.whenThereIsRoom(next) }
    }

    public func whenThereIsRoom(_ read: @escaping @Sendable () -> Void) {
        let isNow = lock.withLock { () -> Bool in
            if outstanding < limit { return true }
            waiting = read
            return false
        }
        if isNow { total.whenThereIsRoom(read) }
    }
}
