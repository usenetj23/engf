import Foundation
import os

public struct HostRegex: Sendable {
    public static let maxPatternLength = 256
    static let maxHostLength = 253
    static let timeLimit: UInt64 = 5_000_000

    private let expression: SendableExpression?

    private struct SendableExpression: @unchecked Sendable { let value: NSRegularExpression }

    public init(_ pattern: String) {
        guard pattern.count <= Self.maxPatternLength,
              (try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive])) != nil,
              let compiled = try? NSRegularExpression(pattern: "\\A(?:" + pattern + ")\\z", options: [.caseInsensitive]) else {
            expression = nil
            return
        }
        expression = SendableExpression(value: compiled)
    }

    public static func isValid(_ pattern: String) -> Bool { HostRegex(pattern).expression != nil }

    enum Outcome: UInt8 { case no, yes, timedOut }

    public func matches(_ host: String, whenTimedOut: Bool = false) -> Bool {
        switch outcome(host) {
        case .no: false
        case .yes: true
        case .timedOut: whenTimedOut
        }
    }

    func outcome(_ host: String, within limit: UInt64 = timeLimit) -> Outcome {
        guard let regex = expression?.value, host.utf16.count <= Self.maxHostLength else { return .no }
        let start = Self.clock()
        var found = false, timedOut = false
        let whole = NSRange(host.startIndex..., in: host)
        regex.enumerateMatches(in: host, options: [.reportProgress, .anchored], range: whole) { result, flags, stop in
            if let result { found = result.range == whole; stop.pointee = true }
            else if flags.contains(.progress), Self.clock() &- start > limit { timedOut = true; stop.pointee = true }
        }
        return found ? .yes : timedOut ? .timedOut : .no
    }

    static func clock() -> UInt64 { clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) }
}

struct ExpressionBudget {
    static let total: UInt64 = 25_000_000
    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "rules")

    private var left = total

    mutating func run(_ expression: HostRegex, on host: String) -> HostRegex.Outcome {
        guard left > 0 else { return .timedOut }
        let start = HostRegex.clock()
        let outcome = expression.outcome(host, within: min(left, HostRegex.timeLimit))
        left -= min(left, HostRegex.clock() &- start)
        if left == 0 { Self.log.notice("Regular expressions used up their time for one connection: the rest count as whichever answer lets less through") }
        return outcome
    }
}
