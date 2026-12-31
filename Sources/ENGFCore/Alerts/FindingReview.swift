import Foundation

public enum ReviewState: String, Sendable, Hashable, CaseIterable, Identifiable {
    case open, reviewed, resolved

    public var id: String { rawValue }
    public var title: String { switch self { case .open: tr("Open##state"); case .reviewed: tr("Reviewed"); case .resolved: tr("Resolved") } }
}

public struct ReviewMark: Sendable, Hashable {
    public var state: ReviewState
    public var at: Date

    public init(state: ReviewState, at: Date) { self.state = state; self.at = at }
}

public struct FindingReviewLedger: Sendable, Equatable {
    public static let markLifetime: TimeInterval = 30 * 86_400

    public private(set) var marks: [String: ReviewMark] = [:]

    public init() {}

    init(marks: [String: ReviewMark]) { self.marks = marks }

    public static func key(_ finding: SecurityAlert) -> String { "finding|" + finding.id }
    public static func key(_ incident: Incident) -> String { "incident|" + incident.reviewKey }

    public func state(key: String, lastSeen: Date) -> ReviewState {
        guard let mark = marks[key] else { return .open }
        return mark.state == .resolved && lastSeen > mark.at ? .open : mark.state
    }

    public func hasRecurred(key: String, lastSeen: Date) -> Bool {
        guard let mark = marks[key] else { return false }
        return mark.state == .reviewed && lastSeen > mark.at
    }

    public mutating func set(_ state: ReviewState, key: String, at: Date) {
        marks[key] = state == .open ? nil : ReviewMark(state: state, at: at)
    }

    public func state(of finding: SecurityAlert) -> ReviewState { state(key: Self.key(finding), lastSeen: finding.occurredAt) }
    public func hasRecurred(_ finding: SecurityAlert) -> Bool { hasRecurred(key: Self.key(finding), lastSeen: finding.occurredAt) }
    public func state(of incident: Incident) -> ReviewState { state(key: Self.key(incident), lastSeen: incident.last) }
    public func hasRecurred(_ incident: Incident) -> Bool { hasRecurred(key: Self.key(incident), lastSeen: incident.last) }

    @discardableResult
    public mutating func prune(before cutoff: Date) -> Int {
        let before = marks.count
        marks = marks.filter { $0.value.at >= cutoff }
        return before - marks.count
    }
}

extension Incident {
    public var reviewKey: String {
        guard let bar = id.lastIndex(of: "|") else { return id }
        return String(id[..<bar])
    }
}
