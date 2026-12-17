import Foundation

public struct HostRegex: Sendable {
    public static let maxPatternLength = 256
    static let maxHostLength = 253
    static let timeLimit: TimeInterval = 0.005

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

    func outcome(_ host: String) -> Outcome {
        guard let regex = expression?.value, host.utf16.count <= Self.maxHostLength else { return .no }
        let deadline = Date().addingTimeInterval(Self.timeLimit)
        var found = false, timedOut = false
        let whole = NSRange(host.startIndex..., in: host)
        regex.enumerateMatches(in: host, options: [.reportProgress, .anchored], range: whole) { result, flags, stop in
            if let result { found = result.range == whole; stop.pointee = true }
            else if flags.contains(.progress), Date() > deadline { timedOut = true; stop.pointee = true }
        }
        return found ? .yes : timedOut ? .timedOut : .no
    }
}
