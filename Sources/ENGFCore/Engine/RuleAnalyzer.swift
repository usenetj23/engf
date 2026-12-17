import Foundation

public enum RuleSuggestionKind: String, Sendable, Hashable, Codable {
    case redundant
    case unreachable
    case appMissing
    case unused
    case noIdentityCheck
    case idlePriority
    case programChanged

    public var tag: String {
        switch self {
        case .redundant: "Redundant"; case .unreachable: "Never reached"; case .appMissing: "App missing"; case .unused: "Unused"; case .programChanged: "Program changed"
        case .noIdentityCheck: "No identity check"; case .idlePriority: "Needless priority"
        }
    }
}

public struct RuleSuggestion: Sendable, Hashable, Identifiable {
    public var ruleID: UUID
    public var kind: RuleSuggestionKind
    public var coveredBy: UUID? = nil
    public var id: String { "\(ruleID)-\(kind.rawValue)" }
}

public final class RuleComparison {
    fileprivate let rules: [Rule]
    fileprivate let circumstances: RuleAnalysis.Circumstances
    fileprivate let places: [UUID: Int]
    fileprivate let analysis: RuleAnalysis
    fileprivate let unreachable: [UUID: UUID]?

    public init(_ rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup] = [], profiles: [Profile] = [],
                blocked: BlocklistIndex = BlocklistIndex(lists: []), order: [UUID]? = nil) {
        self.rules = rules
        circumstances = RuleAnalysis.Circumstances(groups: groups, profiles: profiles, blocked: blocked, order: order, appGroups: appGroups)
        places = Dictionary(rules.enumerated().map { ($1.id, $0) }, uniquingKeysWith: { first, _ in first })
        analysis = RuleAnalysis(rules, in: circumstances)
        unreachable = order == nil ? nil : RuleAnalyzer.covered(analysis.unreachable())
    }

    fileprivate func relations(of rule: Rule) -> RuleAnalysis.Relations? {
        if let place = places[rule.id], rules[place] == rule { return analysis.relations(of: place) }
        return RuleAnalysis(rules, in: circumstances, explained: rule).relations()
    }
}

public enum RuleAnalyzer {
    public static func suggestions(rules: [Rule], groups: [RuleGroup], profiles: [Profile] = [],
                                   blocked: BlocklistIndex = BlocklistIndex(lists: []), now: Date = Date(), appInstalled: (AppRef) -> Bool = defaultAppInstalled,
                                   codeHashes: (String) -> Set<String>? = AppIdentityResolver.codeHashes(executablePath:),
                                   order: [UUID]? = nil, appGroups: [AppGroup] = [], unusedAfterDays: Int = 90) -> [RuleSuggestion] {
        let circumstances = RuleAnalysis.Circumstances(groups: groups, profiles: profiles, blocked: blocked, now: now, order: order,
                                                       appGroups: appGroups, unusedAfterDays: unusedAfterDays)
        return RuleAnalysis(rules, in: circumstances, state: { rule in
            guard case .app(let ref) = rule.condition.app else { return .present }
            if !appInstalled(ref) { return .missing }
            guard ref.identifyBy == .path, let pin = ref.pinnedHash, let path = ref.path, !SealedSystemPath.contains(path),
                  let hashes = codeHashes(path), !hashes.contains(pin) else { return .present }
            return .changed
        }).suggestions()
    }

    static func isScheduled(_ rule: Rule, _ appGroups: [AppGroup]) -> Bool {
        if rule.scheduleID != nil || rule.sectionScheduleID != nil { return true }
        guard case .group(let id) = rule.condition.app else { return false }
        return appGroups.contains { $0.id == id && $0.scheduleID != nil }
    }

    public static func unreachable(rules: [Rule], groups: [RuleGroup], profiles: [Profile] = [],
                                   blocked: BlocklistIndex = BlocklistIndex(lists: []), order: [UUID], now: Date = Date(),
                                   appGroups: [AppGroup] = []) -> [UUID: UUID] {
        let circumstances = RuleAnalysis.Circumstances(groups: groups, profiles: profiles, blocked: blocked, now: now, order: order, appGroups: appGroups)
        return covered(RuleAnalysis(rules, in: circumstances).unreachable())
    }

    fileprivate static func covered(_ found: [RuleSuggestion]) -> [UUID: UUID] {
        Dictionary(found.compactMap { found in found.coveredBy.map { (found.ruleID, $0) } }, uniquingKeysWith: { _, last in last })
    }

    public static func defaultAppInstalled(_ ref: AppRef) -> Bool {
        guard let path = ref.path else { return true }
        if ref.identifyBy == .path, VersionedPath.isPattern(path) { return VersionedPath.exists(path) }
        let bundlePath = path.components(separatedBy: ".app/").first.map { path.contains(".app/") ? $0 + ".app" : path } ?? path
        return FileManager.default.fileExists(atPath: bundlePath)
    }

    public static func covers(_ broad: Rule, _ narrow: Rule) -> Bool {
        RuleAnalysis([broad, narrow]).covers(0, 1)
    }

    public static func includes(_ broad: Rule, _ narrow: Rule) -> Bool {
        RuleAnalysis([broad, narrow]).includes(0, 1)
    }

    public static func explanation(for rule: Rule, in rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup] = [],
                                   profiles: [Profile] = [], blocked: BlocklistIndex = BlocklistIndex(lists: []),
                                   appInstalled: (AppRef) -> Bool = defaultAppInstalled, order: [UUID]? = nil) -> String {
        explanation(for: rule, in: RuleComparison(rules, groups: groups, appGroups: appGroups, profiles: profiles, blocked: blocked, order: order),
                    appInstalled: appInstalled)
    }

    public static func explanation(for rule: Rule, in comparison: RuleComparison, appInstalled: (AppRef) -> Bool = defaultAppInstalled) -> String {
        let appGroups = comparison.circumstances.appGroups
        var parts: [String] = []
        if !rule.isEnabled { return "This rule is turned off, so connections fall through to the next rule or your mode." }
        let group = comparison.circumstances.groups.first { $0.id == rule.groupID }
        if let group, !group.isEnabled { return "This rule’s group “\(group.name)” is turned off, so the rule does not apply." }
        if case .app(let ref) = rule.condition.app, !appInstalled(ref) {
            return "The app with this code signature is no longer installed, so this rule can’t match anything."
        }
        if let covers = comparison.unreachable {
            guard let id = covers[rule.id] else { return "Rules are read top to bottom: this one decides what nothing above it matches." }
            let name = comparison.rules.first { $0.id == id }.map { "“\($0.title(appGroups: appGroups))”" } ?? "A blocklist"
            return "\(name) above matches every connection this rule would, so it never decides."
        }
        let relations = comparison.relations(of: rule)
        let overridden = relations?.overridden ?? 0
        if rule.isPriority {
            parts.append(overridden == 0
                ? "Priority rule: it decides before every rule that is not a priority rule, and before blocklists."
                : "Priority rule: it decides before every rule that is not a priority rule, and before blocklists. It overrides \(overridden) \(overridden == 1 ? "rule" : "rules") with a different action.")
        } else if let priority = relations?.priority {
            parts.append("The priority rule “\(priority.title(appGroups: appGroups))” decides first where both match.")
        }
        if let broader = relations?.broader {
            parts.append("More specific than “\(broader.title(appGroups: appGroups))”, so it decides first.")
        }
        if let redundant = relations?.cover {
            parts.append("Every connection this rule matches is already decided the same way by “\(redundant.title(appGroups: appGroups))”.")
        }
        let spec = rule.condition.specificity
        if let conflict = relations?.conflict {
            parts.append(rule.action == .deny
                ? "Conflicts with “\(conflict.title(appGroups: appGroups))”. This rule wins because deny wins a tie."
                : "Conflicts with “\(conflict.title(appGroups: appGroups))”, which wins because deny wins a tie.")
        }
        if parts.isEmpty { parts.append(spec.serverRank == 0 && spec.portRank == 0 ? "Applies when no more specific rule matches." : "No other rule decides the same connections.") }
        return parts.joined(separator: " ")
    }
}
