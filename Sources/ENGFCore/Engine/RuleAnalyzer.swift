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

public enum RuleAnalyzer {
    public static func suggestions(rules: [Rule], groups: [RuleGroup], profiles: [Profile] = [],
                                   blocked: BlocklistIndex = BlocklistIndex(lists: []), now: Date = Date(), appInstalled: (AppRef) -> Bool = defaultAppInstalled,
                                   codeHashes: (String) -> Set<String>? = AppIdentityResolver.codeHashes(executablePath:),
                                   order: [UUID]? = nil, appGroups: [AppGroup] = [], unusedAfterDays: Int = 90) -> [RuleSuggestion] {
        var found: [UUID: RuleSuggestion] = [:]
        for r in rules {
            if case .app(let ref) = r.condition.app, !appInstalled(ref) { found[r.id] = .init(ruleID: r.id, kind: .appMissing) }
            else if case .app(let ref) = r.condition.app, ref.identifyBy == .path, let pin = ref.pinnedHash, let path = ref.path,
                    !SealedSystemPath.contains(path), codeHashes(path).map({ !$0.contains(pin) }) == true { found[r.id] = .init(ruleID: r.id, kind: .programChanged) }
            else if let last = r.lastMatchedAt, now.timeIntervalSince(last) > Double(max(1, unusedAfterDays)) * 86_400 { found[r.id] = .init(ruleID: r.id, kind: .unused) }
        }
        if let order {
            for (id, cover) in unreachable(rules: rules, groups: groups, profiles: profiles, blocked: blocked, order: order, now: now,
                                           appGroups: appGroups)
            where found[id] == nil {
                found[id] = .init(ruleID: id, kind: .unreachable, coveredBy: cover)
            }
            for r in rules where found[r.id] == nil && allowsAnyProgramAtItsPath(r) { found[r.id] = .init(ruleID: r.id, kind: .noIdentityCheck) }
            return rules.compactMap { found[$0.id] }
        }
        var redundancy = Redundancy(rules: rules, groups: groups, profiles: profiles, blocked: blocked, now: now,
                                    unavailable: Set(found.keys), appGroups: appGroups)
        for (id, cover) in redundancy.findAll() { found[id] = .init(ruleID: id, kind: .redundant, coveredBy: cover) }
        for r in rules where found[r.id] == nil {
            if allowsAnyProgramAtItsPath(r) { found[r.id] = .init(ruleID: r.id, kind: .noIdentityCheck) }
            else if r.isPriority && r.isEnabled && !priorityMatters(r, among: rules, hasBlocklists: !blocked.isEmpty, now: now) {
                found[r.id] = .init(ruleID: r.id, kind: .idlePriority)
            }
        }
        return rules.compactMap { found[$0.id] }
    }

    private static let protectedPrefixes = ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/"]

    static func allowsAnyProgramAtItsPath(_ rule: Rule) -> Bool {
        guard rule.action == .allow || (rule.scheduleID != nil && rule.scheduledAction == .allow),
              case .app(let ref) = rule.condition.app, ref.identifyBy == .path, ref.pinnedHash == nil, let path = ref.path else { return false }
        return !protectedPrefixes.contains { path.hasPrefix($0) }
    }

    static func priorityMatters(_ rule: Rule, among rules: [Rule], hasBlocklists: Bool, now: Date) -> Bool {
        if rule.action != .deny, hasBlocklists {
            guard case .host = rule.condition.server else { return true }
        }
        let mine = rule.condition.specificity
        return rules.contains { other in
            guard other.id != rule.id, other.isEnabled, !other.lifetime.isExpired(at: now),
                  other.action != rule.action || other.scheduleID != nil || rule.scheduleID != nil || sharesOutcome(other, rule),
                  !areDisjoint(other, rule) else { return false }
            return other.isPriority || !(other.condition.specificity < mine)
        }
    }

    static func sharesOutcome(_ a: Rule, _ b: Rule) -> Bool {
        let extras = { (r: Rule) in r.extras?.isEmpty == false ? r.extras : nil }
        return a.routeVia != nil || b.routeVia != nil || a.serviceClass != nil || b.serviceClass != nil || extras(a) != extras(b)
    }

    static func areDisjoint(_ a: Rule, _ b: Rule) -> Bool {
        let x = a.condition, y = b.condition
        if x.transport != .any && y.transport != .any && x.transport != y.transport { return true }
        if x.direction != .both && y.direction != .both && x.direction != y.direction { return true }
        if case .single(let m) = x.port, case .single(let n) = y.port, m != n { return true }
        if case .host(let m) = x.server, case .host(let n) = y.server, IPAddress(m) == nil, IPAddress(n) == nil,
           m.lowercased() != n.lowercased() { return true }
        if case .app(let m) = x.app, case .app(let n) = y.app, a.coversHelpers != true, b.coversHelpers != true,
           let first = m.bundleID, let second = n.bundleID, first != second { return true }
        return false
    }

    static func isScheduled(_ rule: Rule, _ appGroups: [AppGroup]) -> Bool {
        if rule.scheduleID != nil || rule.sectionScheduleID != nil { return true }
        guard case .group(let id) = rule.condition.app else { return false }
        return appGroups.contains { $0.id == id && $0.scheduleID != nil }
    }

    public static func unreachable(rules: [Rule], groups: [RuleGroup], profiles: [Profile] = [],
                                   blocked: BlocklistIndex = BlocklistIndex(lists: []), order: [UUID], now: Date = Date(),
                                   appGroups: [AppGroup] = []) -> [UUID: UUID] {
        let enabledGroups = Set(groups.filter(\.isEnabled).map(\.id))
        let position = Dictionary(order.enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: { first, _ in first })
        let live = rules.filter { $0.isEnabled && enabledGroups.contains($0.groupID) && !$0.lifetime.isExpired(at: now) && !isScheduled($0, appGroups) }
            .sorted { (position[$0.id] ?? .max) < (position[$1.id] ?? .max) }
        var found: [UUID: UUID] = [:]
        for (i, rule) in live.enumerated() {
            let above = live[..<i].first { other in
                other.exceptionForBlocklistID == nil && includes(other, rule) && Redundancy.outlasts(other, rule)
                    && profiles.allSatisfy { !$0.enabledGroupIDs.contains(rule.groupID) || $0.enabledGroupIDs.contains(other.groupID) }
            }
            if let above {
                found[rule.id] = above.id
            } else if rule.condition.direction == .outgoing, case .host(let name) = rule.condition.server {
                let isAddress = IPAddress(name) != nil
                let own = position[rule.id] ?? .max
                if let hit = blocked.match(host: isAddress ? nil : name, ip: isAddress ? name : nil,
                                           where: { (position[$0.listID] ?? .max) < own }, rank: { position[$0.listID] ?? .max }) {
                    found[rule.id] = hit.listID
                }
            }
        }
        return found
    }

    public static func defaultAppInstalled(_ ref: AppRef) -> Bool {
        guard let path = ref.path else { return true }
        if ref.identifyBy == .path, VersionedPath.isPattern(path) { return VersionedPath.exists(path) }
        let bundlePath = path.components(separatedBy: ".app/").first.map { path.contains(".app/") ? $0 + ".app" : path } ?? path
        return FileManager.default.fileExists(atPath: bundlePath)
    }

    public static func covers(_ broad: Rule, _ narrow: Rule) -> Bool {
        broad.condition != narrow.condition && decidesAlike(broad, narrow)
    }

    static func decidesAlike(_ broad: Rule, _ narrow: Rule) -> Bool {
        guard broad.action == narrow.action, broad.exceptionForBlocklistID == nil,
              broad.isPriority || !narrow.isPriority else { return false }
        return includes(broad, narrow)
    }

    public static func includes(_ broad: Rule, _ narrow: Rule) -> Bool {
        if broad.action == .pass { return false }
        let b = broad.condition, n = narrow.condition
        if broad.action == .allow, narrow.action != .allow, b.app != .any, b.app != .appleServices { return false }
        if narrow.vpn != nil || narrow.exitCountry != nil || narrow.asksForRelay || (narrow.coversHelpers == true && broad.coversHelpers != true) { return false }
        if broad.action == .allow, case .app(let x) = b.app, case .app(let y) = n.app, x.coversVersion(of: y),
           x.teamID == nil || x.teamID != y.teamID { return false }
        let appOK: Bool
        switch (b.app, n.app) {
        case (.any, _): appOK = true
        case (.app(let x), .app(let y)):
            appOK = (x.isSameApp(as: y) || x.coversVersion(of: y)) && x.identifyBy == y.identifyBy && (x.pinnedHash == nil || x.pinnedHash == y.pinnedHash)
        case (.group(let x), .group(let y)): appOK = x == y
        case (.tag(let x), .tag(let y)): appOK = x == y
        case (.appleServices, .appleServices): appOK = true
        case (.developer(let x), .developer(let y)): appOK = x.teamID == y.teamID
        case (.developer(let x), .app(let y)): appOK = y.identifyBy == .signature && y.teamID == x.teamID
        default: appOK = false
        }
        let serverOK: Bool
        switch (b.server, n.server) {
        case (.any, _): serverOK = true
        case (.domain(let d), .domain(let e)): serverOK = DomainName.matches(host: e, domain: d)
        case (.domain(let d), .host(let h)): serverOK = DomainName.matches(host: h, domain: d)
        case (.cidr(let x), .cidr(let y)): serverOK = x.covers(y)
        case (.host(let x), .host(let y)): serverOK = x == y
        default: serverOK = false
        }
        let transportOK = b.transport == .any || b.transport == n.transport
        let directionOK = b.direction == .both || b.direction == n.direction
        let interfaceOK = b.interface == .any || b.interface == n.interface
        let geoOK = b.geo == .any || b.geo == n.geo
        let viaOK = (b.via == nil || b.via == n.via) && (b.script == nil || b.script == n.script) && (b.owner == nil || b.owner == n.owner) && (b.whileInterface == nil || b.whileInterface == n.whileInterface) && (!b.verifiedOnly || n.verifiedOnly)
        return appOK && viaOK && (serverOK || b.server == n.server) && b.port.covers(n.port) && transportOK && directionOK && interfaceOK && geoOK
    }

    public static func explanation(for rule: Rule, in rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup] = [],
                                   profiles: [Profile] = [], blocked: BlocklistIndex = BlocklistIndex(lists: []),
                                   appInstalled: (AppRef) -> Bool = defaultAppInstalled, order: [UUID]? = nil) -> String {
        var parts: [String] = []
        if !rule.isEnabled { return "This rule is turned off, so connections fall through to the next rule or your mode." }
        let group = groups.first { $0.id == rule.groupID }
        if let group, !group.isEnabled { return "This rule’s group “\(group.name)” is turned off, so the rule does not apply." }
        if case .app(let ref) = rule.condition.app, !appInstalled(ref) {
            return "The app with this code signature is no longer installed, so this rule can’t match anything."
        }
        if let order {
            let covers = unreachable(rules: rules, groups: groups, profiles: profiles, blocked: blocked, order: order, appGroups: appGroups)
            guard let id = covers[rule.id] else { return "Rules are read top to bottom: this one decides what nothing above it matches." }
            let name = rules.first { $0.id == id }.map { "“\($0.title(appGroups: appGroups))”" } ?? "A blocklist"
            return "\(name) above matches every connection this rule would, so it never decides."
        }
        let others = rules.filter { $0.id != rule.id && $0.isEnabled && !$0.lifetime.isExpired(at: Date()) }
        if rule.isPriority {
            let overridden = others.filter { !$0.isPriority && $0.action != rule.action && overlaps($0, rule) }.count
            parts.append(overridden == 0
                ? "Priority rule: it decides before every rule that is not a priority rule, and before blocklists."
                : "Priority rule: it decides before every rule that is not a priority rule, and before blocklists. It overrides \(overridden) \(overridden == 1 ? "rule" : "rules") with a different action.")
        } else if let priority = others.first(where: { $0.isPriority && $0.action != rule.action && overlaps($0, rule) }) {
            parts.append("The priority rule “\(priority.title(appGroups: appGroups))” decides first where both match.")
        }
        if let broader = others.first(where: { covers($0, rule) && $0.condition.specificity < rule.condition.specificity }) {
            parts.append("More specific than “\(broader.title(appGroups: appGroups))”, so it decides first.")
        }
        let redundancy = Redundancy(rules: rules, groups: groups, profiles: profiles, blocked: blocked, now: Date(), unavailable: [],
                                    appGroups: appGroups)
        if let id = redundancy.cover(for: rule), let redundant = rules.first(where: { $0.id == id }) {
            parts.append("Every connection this rule matches is already decided the same way by “\(redundant.title(appGroups: appGroups))”.")
        }
        let spec = rule.condition.specificity
        if let conflict = others.first(where: { $0.isPriority == rule.isPriority && $0.action != rule.action && $0.condition.specificity == spec && overlaps($0, rule) }) {
            parts.append(rule.action == .deny
                ? "Conflicts with “\(conflict.title(appGroups: appGroups))”. This rule wins because deny wins a tie."
                : "Conflicts with “\(conflict.title(appGroups: appGroups))”, which wins because deny wins a tie.")
        }
        if parts.isEmpty { parts.append(spec.serverRank == 0 && spec.portRank == 0 ? "Applies when no more specific rule matches." : "No other rule decides the same connections.") }
        return parts.joined(separator: " ")
    }

    private static func overlaps(_ a: Rule, _ b: Rule) -> Bool { covers(a, b) || covers(b, a) || a.condition == b.condition
        || (a.condition.app == b.condition.app && a.condition.server == b.condition.server) }
}
