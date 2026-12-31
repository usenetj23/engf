import Foundation

public enum FindingFeed {
    public struct Group {
        let findings: [SecurityAlert], isAsked: Bool

        public init(_ findings: [SecurityAlert], isAsked: Bool = true) { self.findings = findings; self.isAsked = isAsked }
    }

    public static func kept(_ groups: [Group], ignoredKinds: Set<SecurityAlertKind>, ignoredHosts: Set<String>, clearedAt: Date?,
                            isNormal: (SecurityAlert) -> Bool) -> [SecurityAlert] {
        let all = groups.flatMap { group in group.findings.map { (finding: $0, isAsked: group.isAsked) } }
        var block = FindingCore.ask(.kept) {
            $0.list(ignoredKinds) { $0.byte($1.wireCode) }
            $0.list(ignoredHosts) { $0.text($1) }
            $0.optional(clearedAt) { $0.time($1) }
            $0.list(all) { wire, item in
                wire.byte(item.finding.kind.wireCode); wire.time(item.finding.occurredAt); wire.text(item.finding.entity)
                wire.flag(item.isAsked); wire.flag(isNormal(item.finding))
            }
        }
        return block?.list { all[$0.count()].finding } ?? all.map(\.finding)
    }

    public static func takesPlace(_ new: SecurityAlert, of kept: SecurityAlert, clearedAt: Date?) -> Bool {
        var block = FindingCore.ask(.takesPlace) {
            $0.optional(clearedAt) { $0.time($1) }
            $0.time(kept.occurredAt)
            for finding in [kept, new] { $0.byte(finding.severity.wireCode); $0.number(finding.bytes ?? 0) }
        }
        return block?.flag() ?? true
    }

    public struct Criticals {
        public let handled: [String: Date]
        public let new: [SecurityAlert]
        public let mayLockDown: Bool

        public init(_ findings: [SecurityAlert], handled: [String: Date], now: Date) {
            let ids = Array(handled)
            var block = FindingCore.ask(.criticals) {
                $0.time(now)
                $0.list(ids) { $0.text($1.key); $0.time($1.value) }
                $0.list(findings) { $0.text($1.id); $0.byte($1.kind.wireCode); $0.byte($1.severity.wireCode) }
            }
            var known = handled
            for place in block?.list({ $0.count() }) ?? [] { known[ids[place].key] = nil }
            new = block?.list { findings[$0.count()] } ?? []
            for finding in new { known[finding.id] = now }
            self.handled = known
            mayLockDown = block?.flag() ?? false
        }
    }
}
