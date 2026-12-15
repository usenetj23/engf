import Foundation

public enum IncidentConfidence: Int, Sendable, Codable, Hashable, CaseIterable, Comparable {
    case low, medium, high

    public var title: String { switch self { case .low: "Low"; case .medium: "Medium"; case .high: "High" } }
    public static func < (lhs: IncidentConfidence, rhs: IncidentConfidence) -> Bool { lhs.rawValue < rhs.rawValue }
}

public struct Incident: Sendable, Hashable, Identifiable {
    public enum Subject: Sendable, Hashable {
        case program(String)
        case host(String)

        public var name: String {
            switch self { case .program(let n), .host(let n): n }
        }
    }

    public var id: String
    public var subject: Subject
    public var title: String
    public var first: Date
    public var last: Date
    public var findings: [SecurityAlert]
    public var techniques: [AttackTechnique]
    public var tactics: [String]
    public var killChainFamilies: [String]
    public var confidence: IncidentConfidence

    public init(id: String, subject: Subject, title: String, first: Date, last: Date, findings: [SecurityAlert],
                techniques: [AttackTechnique], tactics: [String], killChainFamilies: [String], confidence: IncidentConfidence) {
        self.id = id; self.subject = subject; self.title = title; self.first = first; self.last = last
        self.findings = findings; self.techniques = techniques; self.tactics = tactics
        self.killChainFamilies = killChainFamilies; self.confidence = confidence
    }
}

public enum IncidentBuilder {
    public static let defaultWindow: TimeInterval = 86_400

    public static func incidents(from findings: [SecurityAlert], window: TimeInterval = defaultWindow) -> [Incident] {
        var groups: [String: (subject: Incident.Subject, findings: [SecurityAlert])] = [:]
        for finding in findings {
            guard let (key, subject) = subject(of: finding) else { continue }
            groups[key, default: (subject, [])].findings.append(finding)
        }
        var result: [Incident] = []
        for (key, group) in groups {
            let sorted = group.findings.sorted { ($0.occurredAt, $0.id) < ($1.occurredAt, $1.id) }
            var run: [SecurityAlert] = []
            for finding in sorted {
                if let previous = run.last, finding.occurredAt.timeIntervalSince(previous.occurredAt) >= window {
                    result.append(make(key: key, subject: group.subject, findings: run))
                    run = []
                }
                run.append(finding)
            }
            if !run.isEmpty { result.append(make(key: key, subject: group.subject, findings: run)) }
        }
        return result.sorted { ($1.last, $0.id) < ($0.last, $1.id) }
    }

    static func subject(of finding: SecurityAlert) -> (String, Incident.Subject)? {
        if let app = finding.appNames.lazy.map({ $0.trimmingCharacters(in: .whitespacesAndNewlines) }).first(where: { !$0.isEmpty }) {
            return ("program:" + app.lowercased(), .program(app))
        }
        let host = finding.entity.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !host.hasPrefix("app:") else { return nil }
        return ("host:" + host.lowercased(), .host(host))
    }

    static func make(key: String, subject: Incident.Subject, findings: [SecurityAlert]) -> Incident {
        let first = findings.first?.occurredAt ?? .distantPast
        let last = findings.last?.occurredAt ?? first
        var seen = Set<String>()
        let techniques = findings.flatMap(\.kind.attackTechniques).filter { seen.insert($0.id).inserted }
            .sorted { $0.id < $1.id }
        let tactics = Array(Set(techniques.flatMap(\.tactics))).sorted()
        let families = Array(Set(findings.filter { $0.severity != .info }.compactMap(\.kind.killChainFamily))).sorted()
        return Incident(id: "\(key)|\(Int(first.timeIntervalSince1970))", subject: subject,
                        title: title(subject: subject, findings: findings), first: first, last: last,
                        findings: findings, techniques: techniques, tactics: tactics, killChainFamilies: families,
                        confidence: confidence(of: findings))
    }

    public static func confidence(of findings: [SecurityAlert]) -> IncidentConfidence {
        let counted = findings.filter { $0.severity != .info }
        if counted.contains(where: { $0.kind == .killchain }) { return .high }
        let kinds = Set(counted.map(\.kind)).count
        let severity = counted.map(\.severity).max().map { $0 == .critical ? 2 : 1 } ?? 0
        let families = Set(counted.compactMap(\.kind.killChainFamily)).count
        let strong = counted.contains { $0.kind.isStrongKillChainEvidence(severity: $0.severity) } ? 1 : 0
        let score = kinds + severity + families + strong
        return score >= 7 ? .high : score >= 4 ? .medium : .low
    }

    static func title(subject: Incident.Subject, findings: [SecurityAlert]) -> String {
        let ranked = findings.sorted { ($1.severity, $0.occurredAt) < ($0.severity, $1.occurredAt) }
        var kinds: [SecurityAlertKind] = []
        for finding in ranked where !kinds.contains(finding.kind) { kinds.append(finding.kind) }
        guard let top = kinds.first else { return subject.name }
        let more = kinds.count - 1
        let tail = more == 0 ? "" : more == 1 ? " and 1 more kind" : " and \(more) more kinds"
        return "\(subject.name): \(top.title)\(tail)"
    }
}
