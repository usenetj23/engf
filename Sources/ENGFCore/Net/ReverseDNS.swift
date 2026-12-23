import Foundation
#if canImport(Darwin)
import Darwin
#endif

public enum ReverseDNS: Sendable {
    public static let concurrentLookups = 8
    public static let waitingLookups = 256

    public enum Lookup: Sendable, Equatable {
        case answered(String?)
        case busy
    }

    private static let gate = LookupGate(running: concurrentLookups, waiting: waitingLookups)

    public static func lookup(ip: String) async -> String? {
        if case .answered(let name) = await lookupUnlessBusy(ip: ip) { return name }
        return nil
    }

    public static func lookupUnlessBusy(ip: String) async -> Lookup {
        guard ip != "::", ip != "0.0.0.0" else { return .answered(nil) }
        return await withCheckedContinuation { continuation in
            let taken = gate.submit { done in
                Thread.detachNewThread {
                    continuation.resume(returning: .answered(resolve(ip)))
                    done()
                }
            }
            if !taken { continuation.resume(returning: .busy) }
        }
    }

    private static func resolve(_ ip: String) -> String? {
        guard var address = socketAddress(for: ip) else { return nil }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let length = address.length
        let result: Int32 = withUnsafePointer(to: &address.storage) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getnameinfo(sa, length, &host, socklen_t(NI_MAXHOST), nil, 0, NI_NAMEREQD)
            }
        }
        let name = result == 0 ? String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self).lowercased() : nil
        return (name?.isEmpty ?? true) ? nil : name
    }

    static func socketAddress(for ip: String) -> (storage: sockaddr_storage, length: socklen_t)? {
        var storage = sockaddr_storage()
        if ip.contains(":") {
            var v6 = sockaddr_in6()
            guard inet_pton(AF_INET6, ip, &v6.sin6_addr) == 1 else { return nil }
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            copy(v6, into: &storage)
            return (storage, socklen_t(MemoryLayout<sockaddr_in6>.size))
        }
        var v4 = sockaddr_in()
        guard inet_pton(AF_INET, ip, &v4.sin_addr) == 1 else { return nil }
        v4.sin_family = sa_family_t(AF_INET)
        v4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        copy(v4, into: &storage)
        return (storage, socklen_t(MemoryLayout<sockaddr_in>.size))
    }

    private static func copy<T>(_ value: T, into storage: inout sockaddr_storage) {
        withUnsafeBytes(of: value) { source in
            withUnsafeMutableBytes(of: &storage) { target in
                target.copyMemory(from: UnsafeRawBufferPointer(rebasing: source.prefix(target.count)))
            }
        }
    }
}

final class LookupGate: @unchecked Sendable {
    typealias Job = @Sendable (_ done: @escaping @Sendable () -> Void) -> Void

    private let lock = NSLock()
    private let mostRunning: Int
    private let mostWaiting: Int
    private var runningCount = 0
    private var queue: [Job] = []
    private var head = 0

    init(running: Int, waiting: Int) {
        mostRunning = max(1, running)
        mostWaiting = max(0, waiting)
    }

    var counts: (running: Int, waiting: Int) { lock.withLock { (runningCount, queue.count - head) } }

    func submit(_ job: @escaping Job) -> Bool {
        let startNow: Bool? = lock.withLock {
            if runningCount < mostRunning { runningCount += 1; return true }
            guard queue.count - head < mostWaiting else { return nil }
            queue.append(job)
            return false
        }
        guard let startNow else { return false }
        if startNow { job { self.finished() } }
        return true
    }

    private func finished() {
        let next: Job? = lock.withLock {
            guard head < queue.count else { runningCount -= 1; return nil }
            let job = queue[head]
            head += 1
            if head == queue.count {
                queue.removeAll(keepingCapacity: true); head = 0
            } else if head * 2 >= queue.count {
                queue.removeFirst(head); head = 0
            }
            return job
        }
        next? { self.finished() }
    }
}
