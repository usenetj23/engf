import Foundation

public enum IncidentConfidence: Int, Sendable, Codable, Hashable, CaseIterable, Comparable {
    case low, medium, high

    public var title: String { switch self { case .low: tr("Low"); case .medium: tr("Medium"); case .high: tr("High") } }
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
        guard var block = FindingCore.ask(.incidents, { $0.number(window.bitPattern); $0.list(findings) { $0.raised($1) } }) else { return [] }
        return block.list { block in
            let id = block.text(), isProgram = block.flag(), name = block.text()
            let members = block.list { findings[$0.count()] }, families = block.list { $0.text() }
            let confidence = IncidentConfidence(rawValue: Int(block.number(UInt8.self))) ?? .low
            let top = SecurityAlertKind(wireCode: block.number()), more = block.count()
            var seen = Set<String>()
            let techniques = members.flatMap(\.kind.attackTechniques).filter { seen.insert($0.id).inserted }.sorted { $0.id < $1.id }
            let first = members.first?.occurredAt ?? .distantPast
            return Incident(id: id, subject: isProgram ? .program(name) : .host(name), title: title(name, top, more: more),
                            first: first, last: members.last?.occurredAt ?? first, findings: members, techniques: techniques,
                            tactics: Set(techniques.flatMap(\.tactics)).sorted(), killChainFamilies: families, confidence: confidence)
        }
    }

    private static func title(_ name: String, _ top: SecurityAlertKind?, more: Int) -> String {
        guard let top else { return name }
        return more == 0 ? "\(name): \(top.title)" : tr("\(name): \(top.title) and \(more) more kinds")
    }
}
