import Foundation
import ENGFCore

enum RuleMark: CaseIterable {
    case watched
    case held
    case reported
    case temporary
    case limitedModel

    var note: String {
        switch self {
        case .watched: stored("Let through while eNGF watches this new application")
        case .held: stored("Blocked until its report in Quarantine is answered")
        case .reported: stored("Made from the report on a new application")
        case .temporary: stored("Temporary decision")
        case .limitedModel: LocalModelLimit.mark
        }
    }
}

enum OwnGroupName: String, CaseIterable {
    case mine = "My Rules"
    case openSnitch = "OpenSnitch Import"
    case luLu = "LuLu rules"
    case imported = "Imported rules"
    case iCloud = "Apple iCloud"

    static let prefixes = [AgentContainment.groupNamePrefix, "Only in "]
}

enum ReservedText {
    static let rulePrefixes = [ConfigurationUsage.autoBlockNamePrefix, ConfigurationUsage.rateBlockNamePrefix]

    static func of(_ rule: Rule) -> [String] {
        let name = trimmed(rule.name), notes = trimmed(rule.notes)
        return (RuleMark.allCases.contains { $0.note == notes } ? [notes] : []) + (rulePrefixes.contains { name.hasPrefix(trimmed($0)) } ? [name] : [])
    }

    static func ofGroup(_ name: String) -> String? {
        let name = trimmed(name)
        return OwnGroupName(rawValue: name) != nil || OwnGroupName.prefixes.contains { name.hasPrefix(trimmed($0)) } ? name : nil
    }

    private static func trimmed(_ text: String) -> String { text.trimmingCharacters(in: .whitespacesAndNewlines) }

    static func check(_ old: Rule?, _ new: Rule) throws {
        guard (old.map(of) ?? []) == of(new) else { throw refusal }
    }

    static func check(group old: String?, _ new: String) throws {
        guard old.flatMap(ofGroup) == ofGroup(new) else { throw refusal }
    }

    private static var refusal: ControlFailure {
        ControlFailure(message: "eNGF finds its own rules and groups by this name or note, so engfctl may neither set it nor take it away. Use the eNGF window.",
                       exit: ControlExit.refused)
    }
}

extension Rule {
    var mark: RuleMark? { RuleMark.allCases.first { $0.note == notes } }
}
