import ENGFRust
import Foundation

public struct Refusals: Sendable, Codable, Hashable {
    public var count: Int
    public var isAtLeast: Bool?
    private var last: Last?

    public var verdict: Verdict? {
        get { last?.verdict }
        set { last = Last(newValue, at, earlier) }
    }

    public var at: Date? {
        get { last?.at }
        set { last = Last(verdict, newValue, earlier) }
    }

    public private(set) var earlier: [Refuser] {
        get { last?.earlier ?? [] }
        set { last = Last(verdict, at, newValue) }
    }

    public struct Refuser: Sendable, Codable, Hashable {
        public var verdict: Verdict?
        public var count: Int
    }

    private static let mostRefusers = 4

    fileprivate mutating func add(_ more: Int, after last: Verdict?, isSame: Bool = false) {
        let before = count - earlier.reduce(0) { $0 + $1.count }
        var refusers = earlier
        if before > 0, !isSame {
            if let end = refusers.indices.last, refusers[end].verdict?.source == last?.source {
                refusers[end].count += before
            } else {
                refusers.append(Refuser(verdict: last, count: before))
            }
            if refusers.count > Self.mostRefusers {
                refusers.replaceSubrange(0...1, with: [Refuser(verdict: nil, count: refusers[0].count + refusers[1].count)])
            }
        }
        count += more
        self.last = Last(nil, nil, refusers)
    }

    init(count: Int, isAtLeast: Bool) {
        self.count = count
        self.isAtLeast = isAtLeast ? true : nil
    }

    private final class Last: Sendable, Codable, Hashable {
        let verdict: Verdict?, at: Date?
        let earlier: [Refuser]?

        init?(_ verdict: Verdict?, _ at: Date?, _ earlier: [Refuser]) {
            guard verdict != nil || at != nil || !earlier.isEmpty else { return nil }
            (self.verdict, self.at, self.earlier) = (verdict, at, earlier.isEmpty ? nil : earlier)
        }

        static func == (a: Last, b: Last) -> Bool { a.verdict == b.verdict && a.at == b.at && a.earlier == b.earlier }
        func hash(into hasher: inout Hasher) { hasher.combine(verdict); hasher.combine(at); hasher.combine(earlier) }
    }
}


extension Connection {
    public var wasRefused: Bool { state == .blocked || route?.isClosed == true }

    public var attemptsRefused: Int { refused.count }
    public var isRefusedAtLeast: Bool { refusals?.isAtLeast ?? refused.isAtLeast }
    public var attemptsLetThrough: Int { max(0, connectionCount - attemptsRefused) }

    private var refused: (count: Int, isAtLeast: Bool) {
        var isAtLeast = false
        let count = engf_attempts_refused(refusals.map { Int64(max(0, $0.count)) } ?? -1, UInt64(max(0, connectionCount)), wasRefused,
                                          bytesSent > 0 || bytesReceived > 0, &isAtLeast)
        return (Int(clamping: count), isAtLeast)
    }

    public func wasRefused(since start: Date) -> Bool { (refusals?.at ?? lastSeen) >= start && attemptsRefused > 0 }

    public var lastRefusal: (at: Date, verdict: Verdict?)? {
        guard attemptsRefused > 0 else { return nil }
        return (refusals?.at ?? lastSeen, refusals?.verdict ?? (isDenied ? verdict : nil))
    }

    public func refusers(ofNewest count: Int) -> [Refusals.Refuser] {
        let earlier = refusals?.earlier ?? []
        var found = [UInt64](repeating: 0, count: earlier.count + 1)
        engf_attempts_newest(earlier.map { UInt64(max(0, $0.count)) }, earlier.count, UInt64(max(0, attemptsRefused)), UInt64(max(0, count)), &found, found.count)
        let all = earlier + [Refusals.Refuser(verdict: lastRefusal?.verdict, count: 0)]
        return zip(all, found).filter { $1 > 0 }.map { .init(verdict: $0.verdict, count: Int(clamping: $1)) }
    }
}


extension Connection {
    public mutating func startCountingRefusals() {
        refusals = Refusals(count: isDenied || wasRefused ? connectionCount : 0, isAtLeast: false)
    }

    public mutating func addAttempts(of next: Connection) {
        let last = lastRefusal
        keepRefusals()
        if next.isDenied || next.wasRefused {
            refusals?.add(next.connectionCount, after: last?.verdict, isSame: last?.verdict?.source == next.verdict.source)
        } else if let last {
            refusals?.verdict = last.verdict
            refusals?.at = last.at
        }
        connectionCount += next.connectionCount
        if route?.isClosed == true { route = nil }
    }

    public mutating func countLateRefusal(isAnother: Bool = false) -> Bool {
        let isLeft = attemptsLetThrough > 0
        guard !wasRefused || (isAnother && isLeft) else {
            if isLeft, !isAnother {
                keepRefusals()
                refusals?.isAtLeast = true
            }
            return false
        }
        let last = lastRefusal?.verdict
        keepRefusals()
        refusals?.add(isLeft ? 1 : 0, after: last)
        return true
    }

    public mutating func restate(as next: Verdict) {
        if wasRefused, isDenied, refusals?.verdict == nil {
            keepRefusals()
            refusals?.verdict = verdict
        }
        verdict = next
    }

    public mutating func noteSeen(at date: Date) {
        if wasRefused, refusals?.at == nil {
            keepRefusals()
            refusals?.at = lastSeen
        }
        lastSeen = date
    }

    mutating func leaveOut(attempts: Int, refused: Int?) {
        keepRefusals()
        let total = attemptsRefused
        connectionCount -= attempts
        let fewest = min(max(0, total - (refused ?? attempts)), connectionCount)
        refusals?.count = fewest
        if refused == nil, fewest < min(total, connectionCount) { refusals?.isAtLeast = true }
    }

    private mutating func keepRefusals() {
        guard refusals == nil else { return }
        refusals = Refusals(count: attemptsRefused, isAtLeast: isRefusedAtLeast)
    }
}
