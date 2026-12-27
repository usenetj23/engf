import ENGFRust
import Foundation

struct PatternWindow: Sendable {
    enum Pattern {
        case scan(systemPortWeight: Int), burst, guessing(on: Set<UInt16>), upload
    }

    struct Evidence {
        let first: Date, last: Date
        let total: UInt64
        let events: UInt64
    }

    private var events: Events

    init(_ pattern: Pattern, window: TimeInterval, threshold: UInt64, maxStored: Int) {
        let (number, weight, ports): (UInt32, Int, Set<UInt16>) = switch pattern {
        case .scan(let systemPortWeight): (0, systemPortWeight, [])
        case .burst: (1, 1, [])
        case .guessing(let ports): (2, 1, ports)
        case .upload: (3, 1, [])
        }
        events = Events(Array(ports).withUnsafeBufferPointer {
            engf_detect_window_new(number, window, max(0, maxStored), threshold, UInt64(clamping: weight), $0.baseAddress, $0.count)
        })
    }

    private mutating func own() -> OpaquePointer {
        if !isKnownUniquelyReferenced(&events), let copy = engf_detect_window_copy(events.handle) { events = Events(copy) }
        return events.handle
    }

    mutating func observe(ip: String, port: UInt16, amount: UInt64, now: Date) -> Evidence? {
        guard amount > 0 else { return nil }
        let handle = own()
        var found = EngfDetectEvidence()
        let isOver = ip.withCanonicalUTF8 {
            engf_detect_window_observe(handle, $0.baseAddress, $0.count, port, amount, now.timeIntervalSinceReferenceDate, &found)
        }
        guard isOver else { return nil }
        return Evidence(first: Date(timeIntervalSinceReferenceDate: found.first), last: Date(timeIntervalSinceReferenceDate: found.last),
                        total: found.total, events: found.events)
    }

    mutating func reset() { engf_detect_window_clear(own()) }

    private final class Events: @unchecked Sendable {
        let handle: OpaquePointer

        init(_ handle: OpaquePointer) { self.handle = handle }
        deinit { engf_detect_window_free(handle) }
    }
}


extension String {
    var canonical: String { utf8.allSatisfy { $0 < 0x80 } ? self : precomposedStringWithCanonicalMapping }

    func withCanonicalUTF8<R>(_ body: (UnsafeBufferPointer<UInt8>) -> R) -> R {
        var text = canonical
        return text.withUTF8(body)
    }

    init(copying capacity: Int, _ read: (UnsafeMutableBufferPointer<UInt8>) -> Int) {
        var length = 0
        let bytes = [UInt8](unsafeUninitializedCapacity: capacity) { buffer, count in
            buffer.initialize(repeating: 0)
            length = read(buffer)
            count = Swift.min(length, capacity)
        }
        if length > capacity { self.init(copying: length, read) } else { self.init(decoding: bytes, as: UTF8.self) }
    }
}
