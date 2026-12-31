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
        case .redundant: tr("Redundant")
        case .unreachable: tr("Never reached")
        case .appMissing: tr("App missing")
        case .unused: tr("Unused")
        case .noIdentityCheck: tr("No identity check")
        case .idlePriority: tr("Needless priority")
        case .programChanged: tr("Program changed")
        }
    }
}

public struct RuleSuggestion: Sendable, Hashable, Identifiable {
    public var ruleID: UUID
    public var kind: RuleSuggestionKind
    public var coveredBy: UUID? = nil

    public var id: String { ruleID.uuidString + "-" + kind.rawValue }
}

public final class RuleComparison {
    fileprivate let rules: [Rule]
    fileprivate let circumstances: RuleAnalysis.Circumstances
    fileprivate let places: [UUID: Int]
    fileprivate let analysis: RuleAnalysis
    fileprivate let unreachable: [UUID: UUID]?

    public init(_ rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup] = [], profiles: [Profile] = [],
                blocked: BlocklistIndex = BlocklistIndex(lists: []), followsAliases: Bool = false, order: [UUID]? = nil) {
        self.rules = rules
        circumstances = RuleAnalysis.Circumstances(groups: groups, profiles: profiles, blocked: blocked, followsAliases: followsAliases, order: order,
                                                   appGroups: appGroups)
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
                                   blocked: BlocklistIndex = BlocklistIndex(lists: []), followsAliases: Bool = false, now: Date = Date(),
                                   appInstalled: (AppRef) -> Bool = defaultAppInstalled,
                                   codeHashes: (String) -> Set<String>? = AppIdentityResolver.codeHashes(executablePath:),
                                   order: [UUID]? = nil, appGroups: [AppGroup] = [], unusedAfterDays: Int = 90) -> [RuleSuggestion] {
        let circumstances = RuleAnalysis.Circumstances(groups: groups, profiles: profiles, blocked: blocked, followsAliases: followsAliases, now: now, order: order,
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
        let bundleEnd = path.range(of: ".app/")
        let checked = bundleEnd.map { String(path[..<$0.lowerBound]) + ".app" } ?? path
        return FileManager.default.fileExists(atPath: checked)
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
        if let reason = reasonItNeverApplies(rule, comparison.circumstances.groups, appInstalled) { return reason }
        let title = { (other: Rule) in other.title(appGroups: comparison.circumstances.appGroups) }
        if let takenAbove = comparison.unreachable {
            guard let above = takenAbove[rule.id] else { return tr("Rules are read top to bottom: this one decides what nothing above it matches.") }
            return comparison.rules.first { $0.id == above }.map { tr("“\(title($0))” above matches every connection this rule would, so it never decides.") }
                ?? tr("A blocklist above matches every connection this rule would, so it never decides.")
        }
        let found = comparison.relations(of: rule)
        let sentences = [
            priorityNote(rule, found, title),
            found?.broader.map { tr("More specific than “\(title($0))”, so it decides first.") },
            found?.cover.map { tr("Every connection this rule matches is already decided the same way by “\(title($0))”.") },
            found?.conflict.map { other in
                rule.action == .deny ? tr("Conflicts with “\(title(other))”. This rule wins because deny wins a tie.")
                    : tr("Conflicts with “\(title(other))”, which wins because deny wins a tie.")
            },
        ].compactMap { $0 }
        if !sentences.isEmpty { return sentences.joined(separator: " ") }
        let specificity = rule.condition.specificity
        let catchAll = specificity.serverRank == 0 && specificity.portRank == 0
        return catchAll ? tr("Applies when no more specific rule matches.") : tr("No other rule decides the same connections.")
    }

    private static func reasonItNeverApplies(_ rule: Rule, _ groups: [RuleGroup], _ appInstalled: (AppRef) -> Bool) -> String? {
        guard rule.isEnabled else { return tr("This rule is turned off, so connections fall through to the next rule or your mode.") }
        if let group = groups.first(where: { $0.id == rule.groupID }), !group.isEnabled {
            return tr("This rule’s group “\(group.name)” is turned off, so the rule does not apply.")
        }
        guard case .app(let ref) = rule.condition.app, !appInstalled(ref) else { return nil }
        return tr("The app with this code signature is no longer installed, so this rule can’t match anything.")
    }

    private static func priorityNote(_ rule: Rule, _ found: RuleAnalysis.Relations?, _ title: (Rule) -> String) -> String? {
        guard rule.isPriority else {
            return found?.priority.map { tr("The priority rule “\(title($0))” decides first where both match.") }
        }
        let first = tr("Priority rule: it decides before every rule that is not a priority rule, and before blocklists.")
        let overridden = found?.overridden ?? 0
        guard overridden > 0 else { return first }
        return first + " " + tr("It overrides \(overridden) rules with a different action.")
    }
}
