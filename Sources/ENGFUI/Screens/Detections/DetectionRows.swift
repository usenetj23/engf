import Foundation
import ENGFCore

nonisolated struct DetectionRow: Identifiable, Equatable, Sendable {
    let kind: SecurityAlertKind
    let title: String
    let isOn: Bool
    let policy: DetectionPolicy
    let found: Int
    let open: Int

    var id: SecurityAlertKind { kind }
    var canBlockHost: Bool { kind.entityIsHost }

    var onSort: Int { isOn ? 1 : 0 }
    var prioritySort: Int { policy.priority.map { 1 + (AlertSeverity.allCases.firstIndex(of: $0) ?? 0) } ?? 0 }
    var blockSort: Int {
        guard canBlockHost else { return -1 }
        switch policy.block { case .none: return 0; case .day: return 1; case .forever: return 2 }
    }
    var notifySort: Int { policy.notify ? 1 : 0 }
    var webhookSort: Int { policy.webhook ? 1 : 0 }
    var captureSort: Int { canBlockHost ? (policy.capture ? 1 : 0) : -1 }
}

enum DetectionFilter: String, CaseIterable, Identifiable {
    case all, found, on, off, acting, canBlockHost

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: tr("All Detections")
        case .found: tr("With Findings")
        case .on: tr("Switched On")
        case .off: tr("Switched Off")
        case .acting: tr("With an Action")
        case .canBlockHost: tr("Can Block a Host")
        }
    }

    func includes(_ row: DetectionRow) -> Bool {
        switch self {
        case .all: true
        case .found: row.found > 0
        case .on: row.isOn
        case .off: !row.isOn
        case .acting: row.policy.block != .none || row.policy.notify || row.policy.webhook || row.policy.capture
        case .canBlockHost: row.canBlockHost
        }
    }
}

enum IncidentFilter: String, CaseIterable, Identifiable {
    case all, high, mediumOrHigher, program, host

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: tr("All Incidents")
        case .high: tr("High Confidence")
        case .mediumOrHigher: tr("Medium or High")
        case .program: tr("Programs")
        case .host: tr("Hosts")
        }
    }

    func includes(_ incident: Incident) -> Bool {
        switch self {
        case .all: true
        case .high: incident.confidence == .high
        case .mediumOrHigher: incident.confidence >= .medium
        case .program: if case .program = incident.subject { true } else { false }
        case .host: if case .host = incident.subject { true } else { false }
        }
    }
}

enum ReviewFilter: String, CaseIterable, Identifiable {
    case all, open, reviewed, resolved

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: tr("All States")
        case .open: tr("Open##state")
        case .reviewed: tr("Reviewed")
        case .resolved: tr("Resolved")
        }
    }

    func includes(_ state: ReviewState) -> Bool {
        switch self {
        case .all: true
        case .open: state == .open
        case .reviewed: state == .reviewed
        case .resolved: state == .resolved
        }
    }
}

extension Incident {
    nonisolated var findingCount: Int { findings.count }
}

enum DetectionColumnHelp {
    static func key(_ id: String) -> String { id == "block" ? "Block Host" : id.capitalized }

    static let findings: [String: String] = [
        "Detection": tr("The kind of finding eNGF looks for"),
        "On": tr("When on, findings of this kind are shown and acted on. When off, they are ignored"),
        "Priority": tr("The severity findings of this kind get. Automatic keeps the severity the detector chose; a critical finding is always announced"),
        "Block Host": tr("When set, the host a new finding is about is denied for 24 hours or forever by a rule on top of the list. Only for kinds that name a host"),
        "Notify": tr("When on, a new finding of this kind shows a notification. Critical findings are announced anyway"),
        "Webhook": tr("When on, a new finding of this kind is posted to the webhook set in Settings, Alerts. Critical findings are posted anyway"),
        "Capture": tr("When on, eNGF saves the flows behind a new finding of this kind, and runs the command-line analyzer chosen in Settings, Intelligence on them. The result is in the finding's inspector. Only for kinds that name a host"),
        "Found": tr("How many findings of this kind are shown now"),
        "Open": tr("How many of them are still open, not reviewed or resolved"),
    ]

    static let incidents: [String: String] = [
        "Incident": tr("The program or host and its most severe kind of finding"),
        "State": tr("Open, Reviewed or Resolved, as you set it. A later finding of a resolved incident opens it again; a reviewed one stays reviewed and shows that it recurred"),
        "Confidence": tr("How sure the grouping is that something is wrong, from the kinds of finding, their severity and the attack stages they cover"),
        "Findings": tr("How many findings the incident joins"),
        "First": tr("When its first finding was raised"),
        "Last": tr("When its latest finding was raised"),
    ]
}
