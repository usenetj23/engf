import SwiftUI
import ENGFCore

enum RulesScope: Hashable {
    case all
    case group(UUID)
    case smart(RuleSmartList)
}

enum ActionFilter: String, CaseIterable, Identifiable {
    case all, allow, deny, ask
    var id: String { rawValue }
    var title: String { self == .all ? "All" : rawValue.capitalized }
    func accepts(_ action: RuleAction) -> Bool {
        switch self {
        case .all: true
        case .allow: action == .allow
        case .deny: action == .deny
        case .ask: action == .ask
        }
    }
}

enum QuickFilter: String, CaseIterable, Identifiable {
    case none, suggestions, disabled, temporary, priority, unapproved
    var id: String { rawValue }
    var title: String {
        switch self {
        case .none: "All Rules"
        case .suggestions: "With Tidy Up Suggestions"
        case .disabled: "Turned Off"
        case .temporary: "Temporary (Has an Expiry)"
        case .priority: "Priority Rules"
        case .unapproved: "Unapproved (Auto-Made)"
        }
    }
    var symbolName: String {
        switch self {
        case .none: "list.bullet"
        case .suggestions: "wand.and.sparkles"
        case .disabled: "poweroff"
        case .temporary: "clock"
        case .priority: "arrow.up.to.line"
        case .unapproved: "hand.raised"
        }
    }
}

nonisolated struct RuleRow: Identifiable {
    let rule: Rule
    let groupName: String
    let groupColor: GroupColor
    let groupIsEnabled: Bool
    let appName: String
    let serverText: String
    let portText: String
    let lifetimeText: String
    let suggestion: RuleSuggestionKind?
    var lifetimeSort: Date {
        switch rule.lifetime {
        case .until(let end): end
        case .untilQuit: .distantFuture.addingTimeInterval(-3)
        case .untilLogout: .distantFuture.addingTimeInterval(-2)
        case .untilRestart: .distantFuture.addingTimeInterval(-1)
        case .forever: .distantFuture
        }
    }
    var blocklist: Blocklist? = nil
    var group: AppBlock? = nil
    var separator: SeparatorHeader? = nil
    var position: Int? = nil
    var separatorID: UUID? = nil
    var separatorColor: GroupColor? = nil
    var isSuspended = false
    var isActive = false
    var isRecentlySeen = false

    var id: UUID { rule.id }
    var isBlocklist: Bool { blocklist != nil }
    var isCollapsed: Bool { group?.hidden != nil }
    var enabledSort: Int { rule.isEnabled ? 1 : 0 }
    var actionSort: String { rule.action.rawValue }
    var directionSort: String { rule.condition.direction.rawValue }
    var matchCount: Int { rule.matchCount }
    var addedSort: Date { rule.createdAt }
    var lastMatchedSort: Date { rule.lastMatchedAt ?? .distantPast }
    var isInert: Bool { !rule.isEnabled || !groupIsEnabled || isSuspended }

    private var namedApps: [AppRef] {
        var refs: [AppRef] = []
        if case .app(let ref) = rule.condition.app { refs.append(ref) }
        if let via = rule.condition.via { refs.append(via) }
        return refs
    }

    func matches(search query: String, in scope: RuleSearchScope = .all) -> Bool {
        let application = [appName] + namedApps.map(\.name)
        let folder = namedApps.compactMap(\.path)
        var bundleID = namedApps.compactMap(\.bundleID)
        if case .developer(let d) = rule.condition.app { bundleID.append(d.teamID) }
        let fields: [String] = switch scope {
        case .all:
            [rule.name, rule.notes, serverText, portText, groupName, lifetimeText, rule.condition.server.kindTitle,
             rule.action.title, suggestion?.tag ?? ""] + application + folder + bundleID
        case .application: application
        case .server: [serverText]
        case .folder: folder
        case .bundleID: bundleID
        case .notes: [rule.notes]
        }
        return fields.contains { $0.localizedCaseInsensitiveContains(query) }
    }
}

public nonisolated struct RuleRate: Hashable, Sendable {
    public var up: Double
    public var down: Double
    public init(up: Double = 0, down: Double = 0) { self.up = up; self.down = down }
}

public struct RuleTraffic: Hashable, Sendable {
    public var sent: UInt64 = 0
    public var received: UInt64 = 0
    public var connections: Int = 0
    public var flows: Int = 0
    public var lastSeen: Date = .distantPast
    public var rateUp: Double = 0
    public var rateDown: Double = 0
    public var isActive: Bool { flows > 0 }
}

extension AppModel {
    func ruleRows(suggestions: [UUID: RuleSuggestionKind]) -> [RuleRow] {
        let orderedGroups = groups.sorted { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.name < $1.name }
        var ordered: [Rule] = orderedGroups.flatMap { rules(in: $0) }
        let known = Set(ordered.map(\.id))
        ordered += rules.filter { !known.contains($0.id) }
        let byID = Dictionary(groups.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        let members: TrafficListMembers = if case .smart(let list) = effectiveRulesScope, list.needsFilter { trafficLists } else { TrafficListMembers() }
        return ordered.map { r in
            let g = byID[r.groupID]
            return RuleRow(rule: r, groupName: g?.name ?? "No group", groupColor: g?.color ?? .gray, groupIsEnabled: (g?.isEnabled ?? false) && isHere(g?.machineID) && isHere(r.machineID),
                           appName: r.isNamedForAnyApp ? r.name : RuleText.appName(r.condition.app, appGroups: appGroups),
                           serverText: serverText(r.condition.server) + RuleSentence.countrySuffix(r.condition.geo), portText: portText(r.condition),
                           lifetimeText: lifetimeText(of: r), suggestion: suggestions[r.id],
                           isSuspended: ruleSeparators.holder(for: r)?.isActive == false,
                           isActive: members.active.contains(r.id), isRecentlySeen: members.used.contains(r.id))
        }
    }

    var suggestionKinds: [UUID: RuleSuggestionKind] {
        Dictionary(ruleSuggestions.map { ($0.ruleID, $0.kind) }, uniquingKeysWith: { a, _ in a })
    }

    func ruleTrafficSummary() -> [UUID: RuleTraffic] {
        var out: [UUID: RuleTraffic] = [:]
        for c in connections {
            guard let ruleID = c.verdict.matchedRuleID else { continue }
            var t = out[ruleID] ?? RuleTraffic()
            t.sent &+= c.bytesSent
            t.received &+= c.bytesReceived
            t.connections += c.connectionCount
            t.flows += 1
            if c.lastSeen > t.lastSeen { t.lastSeen = c.lastSeen }
            out[ruleID] = t
        }
        for (id, rate) in ruleRates { out[id]?.rateUp = rate.up; out[id]?.rateDown = rate.down }
        return out
    }

    func blocklistRuleRows() -> [RuleRow] {
        blocklists.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }.map { list in
            let rule = Rule(id: list.id, name: list.name,
                            notes: "Subscribed blocklist with \(Formatting.count(list.entryCount)) entries, managed on the Blocklists screen.",
                            action: .deny, condition: RuleCondition(direction: list.hasAddressEntries ? .both : .outgoing), isEnabled: list.isEnabled,
                            createdAt: list.updatedAt, lastMatchedAt: list.blockedToday > 0 ? list.updatedAt : nil,
                            matchCount: list.blockedToday, groupID: Self.blocklistsRowGroupID)
            return RuleRow(rule: rule, groupName: "Blocklists", groupColor: .red, groupIsEnabled: true,
                           appName: list.name, serverText: "\(Formatting.count(list.entryCount)) entries",
                           portText: "Any", lifetimeText: "Forever", suggestion: nil, blocklist: list,
                           isSuspended: ruleSeparators.holder(of: list.id)?.isActive == false)
        }
    }

    static let blocklistsRowGroupID = UUID(uuidString: "00000000-0000-0000-0000-e6b10c6b1157")!
}

struct AppBlock: Hashable {
    var isFirst: Bool
    var isLast = true
    var isShaded = false
    var isSingle = false
    var via: String?
    var key: String
    var hidden: Int?
    var hiddenIDs: [UUID]? = nil

    static func key(for rule: Rule) -> String {
        rule.isNamedForAnyApp ? "rule:\(rule.id.uuidString)" : key(for: rule.condition.app)
    }

    static func key(for matcher: AppMatcher) -> String {
        switch matcher {
        case .any: return "any"
        case .appleServices: return "apple-services"
        case .developer(let d): return "developer:\(d.teamID)"
        case .group(let id): return "group:\(id.uuidString)"
        case .tag(let tag): return "tag:\(tag)"
        case .app(let ref):
            if let bundleID = ref.bundleID, !bundleID.isEmpty { return "app:\(bundleID)" }
            guard let path = ref.path, !path.isEmpty else { return "name:\(ref.name)" }
            if let owner = owningApplication(path) { return "app:\(owner.bundleID)" }
            return "path:\(path)"
        }
    }

    private static let owners = FileAnswerCache<(bundleID: String, isMain: Bool)?>()

    private static func owningApplication(_ path: String) -> (bundleID: String, isMain: Bool)? {
        owners.answer(for: path) { AppIdentityResolver.owningApplication(executablePath: $0) }
    }

    static func via(for matcher: AppMatcher) -> String? {
        guard case .app(let ref) = matcher, let path = ref.path, !path.isEmpty,
              owningApplication(path)?.isMain == false else { return nil }
        return (path as NSString).lastPathComponent
    }
}

extension RuleRow {
    static func grouped(byApplication rows: [RuleRow], collapsed: Set<String> = [], keyPrefix: String = "",
                        order: [String] = [], split: [UUID: String] = [:]) -> [RuleRow] {
        let blocklists = rows.filter(\.isBlocklist)
        let blocks = Dictionary(grouping: rows.filter { !$0.isBlocklist }) { split[$0.id] ?? AppBlock.key(for: $0.rule) }
        let isSingleApp = { (row: RuleRow) in if case .app = row.rule.condition.app { true } else { false } }
        let ordered = blocks.sorted { a, b in
            let (i, j) = (order.firstIndex(of: a.key) ?? order.count, order.firstIndex(of: b.key) ?? order.count)
            if i != j { return i < j }
            let (x, y) = (a.value[0], b.value[0])
            if isSingleApp(x) != isSingleApp(y) { return !isSingleApp(x) }
            let names = x.appName.localizedCaseInsensitiveCompare(y.appName)
            return names == .orderedSame ? a.key < b.key : names == .orderedAscending
        }
        var blockCount = 0
        return blocklists + ordered.flatMap { block -> [RuleRow] in
            let (application, members) = block
            let key = keyPrefix + application
            let isSingle = members.count == 1
            if !isSingle { blockCount += 1 }
            let isShaded = !isSingle && !blockCount.isMultiple(of: 2)
            if !isSingle, collapsed.contains(key) { return [collapsedRow(members, key: key, isShaded: isShaded)] }
            return members.enumerated().map { index, row in
                var row = row
                row.group = AppBlock(isFirst: index == 0, isLast: index == members.count - 1, isShaded: isShaded,
                                     isSingle: isSingle, via: AppBlock.via(for: row.rule.condition.app), key: key)
                return row
            }
        }
    }

    static func collapsedRow(_ members: [RuleRow], key: String, isShaded: Bool) -> RuleRow {
        let first = members[0]
        let id = stableUUID(key)
        let rule = Rule(id: id, action: .allow, condition: RuleCondition(app: first.rule.condition.app), createdAt: .distantPast,
                        groupID: id)
        return RuleRow(rule: rule, groupName: "", groupColor: .gray, groupIsEnabled: true, appName: first.appName,
                       serverText: "", portText: "", lifetimeText: "", suggestion: nil,
                       group: AppBlock(isFirst: true, isShaded: isShaded, key: key, hidden: members.count,
                                       hiddenIDs: members.map(\.id)))
    }

    static func stableUUID(_ key: String) -> UUID {
        func fnv(_ seed: UInt64) -> String {
            String(format: "%016llx", key.utf8.reduce(seed) { ($0 ^ UInt64($1)) &* 0x100000001b3 })
        }
        let hex = Array(fnv(0xcbf29ce484222325) + fnv(0x84222325cbf29ce4))
        let parts = [0..<8, 8..<12, 12..<16, 16..<20, 20..<32].map { String(hex[$0]) }
        return UUID(uuidString: parts.joined(separator: "-"))!
    }
}

extension Rule {
    var isNamedForAnyApp: Bool {
        if case .any = condition.app { !name.trimmingCharacters(in: .whitespaces).isEmpty } else { false }
    }
}
