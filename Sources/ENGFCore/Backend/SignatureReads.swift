import ENGFRust
import Foundation

public final class SignatureReads: @unchecked Sendable {
    public enum Answer: UInt8, Sendable, Hashable, CaseIterable {
        case proven, refused, notLocal
        case slow
        case late
        case unreadable
        case busy

        public var isRead: Bool { self == .proven || self == .refused }

        public func isNamed(isNotice: Bool) -> Bool? {
            switch engf_proof_outcome(rawValue, isNotice) {
            case 0: false
            case 1: true
            default: nil
            }
        }
    }

    public static let shared = SignatureReads()

    private static let slowAfter: TimeInterval = 5

    private struct Event {
        var number: UInt64, isNotice: Bool
        var answer: @Sendable (Answer) -> Void
    }

    private struct Program {
        var path: String, hash: String
        var events: [Event] = []
    }

    private let lock = NSLock()
    private let reads: OpaquePointer?
    private var programs: [UInt64: Program] = [:], numbers: [String: UInt64] = [:], last: UInt64 = 0
    private let queue = DispatchQueue(label: "engf.signature-reads", qos: .userInitiated, attributes: .concurrent)
    private let deadlines = DispatchQueue(label: "engf.signature-reads.deadline", qos: .userInteractive)
    private let answers = DispatchQueue(label: "engf.signature-reads.answers", qos: .userInteractive, attributes: .concurrent)
    private let slowAfter: TimeInterval
    private let check: @Sendable (_ path: String, _ hash: String) -> Bool?
    private let volume: @Sendable (_ path: String) -> MountedVolume?

    init(slowAfter: TimeInterval = SignatureReads.slowAfter,
         check: @escaping @Sendable (_ path: String, _ hash: String) -> Bool? = { CodeSignature.isReadable($0) ? SignatureProof.shared.check(path: $0, hash: $1) : nil },
         volume: @escaping @Sendable (_ path: String) -> MountedVolume? = { MountedVolume(holding: $0) }) {
        reads = engf_proof_reads_new(slowAfter)
        self.slowAfter = slowAfter; self.check = check; self.volume = volume
    }

    deinit { engf_proof_reads_free(reads) }

    private static var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    public func prove(path: String, hash: String, isNotice: Bool = false, within nanoseconds: UInt64, _ answer: @escaping @Sendable (Answer) -> Void) {
        guard let volume = volume(path), volume.isLocal else { return answer(.notLocal) }
        let asked: (program: UInt64, event: UInt64, refusal: Answer?) = lock.withLock {
            let key = hash + "|" + path
            let number = numbers[key] ?? last + 1
            let result = engf_proof_reads_ask(reads, number, volume.number, isNotice, Self.now)
            guard result == 0 else { return (0, 0, Answer(rawValue: result) ?? .busy) }
            last += 2
            numbers[key] = number
            programs[number, default: Program(path: path, hash: hash)].events.append(Event(number: last, isNotice: isNotice, answer: answer))
            return (number, last, nil)
        }
        if let refusal = asked.refusal { return answer(refusal) }
        deadlines.asyncAfter(deadline: .now() + .nanoseconds(Int(clamping: nanoseconds))) { [self] in late(asked.event, of: asked.program) }
        startNext()
    }

    private func startNext() {
        while let (number, program) = lock.withLock({ () -> (UInt64, Program)? in
            let number = engf_proof_reads_next(reads, Self.now)
            return programs[number].map { (number, $0) }
        }) {
            queue.async { [self] in
                let isProven = check(program.path, program.hash)
                let events = lock.withLock { () -> [Event] in
                    engf_proof_reads_ended(reads, number, Self.now)
                    return forget(number)
                }
                startNext()
                give(isProven.map { $0 ? .proven : .refused } ?? .unreadable, to: events)
            }
            deadlines.asyncAfter(deadline: .now() + slowAfter) { [self] in
                giveUp()
                startNext()
            }
        }
    }

    private func late(_ event: UInt64, of number: UInt64) {
        let own = lock.withLock { () -> Event? in
            guard let place = programs[number]?.events.firstIndex(where: { $0.number == event }), let own = programs[number]?.events.remove(at: place) else { return nil }
            if engf_proof_reads_left(reads, number, own.isNotice) { _ = forget(number) }
            return own
        }
        if let own { give(.late, to: [own]) }
    }

    private func giveUp() {
        let events = lock.withLock { () -> [Event] in
            var events: [Event] = []
            while true {
                let left = engf_proof_reads_given_up(reads, Self.now)
                guard left != 0 else { return events }
                events += forget(left)
            }
        }
        give(.slow, to: events)
    }

    private func give(_ answer: Answer, to events: [Event]) {
        for event in events { answers.async { event.answer(answer) } }
    }

    private func forget(_ number: UInt64) -> [Event] {
        guard let program = programs.removeValue(forKey: number) else { return [] }
        numbers[program.hash + "|" + program.path] = nil
        return program.events
    }
}
