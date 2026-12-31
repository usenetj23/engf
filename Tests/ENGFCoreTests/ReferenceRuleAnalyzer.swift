import Foundation
@testable import ENGFCore


public enum ReferenceRuleAnalyzer {
    public static func suggestions(rules: [Rule], groups: [RuleGroup], profiles: [Profile] = [],
                                   blocked: BlocklistIndex = BlocklistIndex(lists: []), now: Date = Date(), appInstalled: (AppRef) -> Bool = RuleAnalyzer.defaultAppInstalled,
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
        var redundancy = ReferenceRedundancy(rules: rules, groups: groups, profiles: profiles, blocked: blocked, now: now,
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

    private static func standsApart(_ rule: Rule) -> Bool { rule.vpn != nil || rule.exitCountry != nil || rule.asksForRelay }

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
                other.exceptionForBlocklistID == nil && !standsApart(other) && includes(other, rule) && ReferenceRedundancy.outlasts(other, rule)
                    && profiles.allSatisfy { !$0.enabledGroupIDs.contains(rule.groupID) || $0.enabledGroupIDs.contains(other.groupID) }
            }
            if let above {
                found[rule.id] = above.id
            } else if !standsApart(rule), rule.condition.direction == .outgoing, case .host(let name) = rule.condition.server {
                let isAddress = IPAddress(name) != nil
                let own = position[rule.id] ?? .max
                if let hit = blocked.match(host: isAddress ? nil : name, ip: isAddress ? name : nil,
                                           places: position), (position[hit.listID] ?? .max) < own {
                    found[rule.id] = hit.listID
                }
            }
        }
        return found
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
            let isSame = x.identifyBy == .path ? x.path != nil && x.path == y.path && (x.teamID == y.teamID || !VersionedPath.isPattern(x.path ?? "")) || x.coversVersion(of: y)
                : x.bundleID == y.bundleID && x.teamID == y.teamID
            appOK = isSame && x.identifyBy == y.identifyBy && (x.identifyBy == .signature || x.pinnedHash == nil || x.pinnedHash == y.pinnedHash)
        case (.group(let x), .group(let y)): appOK = x == y
        case (.tag(let x), .tag(let y)): appOK = x == y
        case (.appleServices, .appleServices): appOK = true
        case (.developer(let x), .developer(let y)): appOK = x.teamID == y.teamID
        case (.developer(let x), .app(let y)): appOK = narrow.action == .allow && y.identifyBy == .signature && y.teamID == x.teamID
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
        let viaOK = (b.via == nil || (b.via == n.via && (b.viaAnyDepth == true) == (n.viaAnyDepth == true))) && (b.script == nil || b.script == n.script) && (b.owner == nil || b.owner == n.owner) && (b.whileInterface == nil || b.whileInterface == n.whileInterface) && (!b.verifiedOnly || n.verifiedOnly)
        return appOK && viaOK && (serverOK || b.server == n.server) && b.port.covers(n.port) && transportOK && directionOK && interfaceOK && geoOK
    }

    public static func explanation(for rule: Rule, in rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup] = [],
                                   profiles: [Profile] = [], blocked: BlocklistIndex = BlocklistIndex(lists: []),
                                   appInstalled: (AppRef) -> Bool = RuleAnalyzer.defaultAppInstalled, order: [UUID]? = nil) -> String {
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
        let redundancy = ReferenceRedundancy(rules: rules, groups: groups, profiles: profiles, blocked: blocked, now: Date(), unavailable: [],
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

struct ReferenceRedundancy {
    private let rules: [Rule]
    private let profiles: [Profile]
    private let live: [Rule]
    private let blocked: BlocklistIndex
    private var unavailable: Set<UUID>

    init(rules: [Rule], groups: [RuleGroup], profiles: [Profile], blocked: BlocklistIndex, now: Date, unavailable: Set<UUID>,
         appGroups: [AppGroup] = []) {
        let enabledGroups = Set(groups.filter(\.isEnabled).map(\.id))
        self.rules = rules
        self.profiles = profiles
        self.live = rules.filter { $0.isEnabled && $0.action != .pass && $0.extras?.isEmpty != false && enabledGroups.contains($0.groupID) && !$0.lifetime.isExpired(at: now)
            && !ReferenceRuleAnalyzer.isScheduled($0, appGroups) }
        self.blocked = blocked
        self.unavailable = unavailable
    }

    mutating func findAll() -> [UUID: UUID] {
        var result: [UUID: UUID] = [:]
        let order = live.sorted {
            let a = $0.condition.specificity, b = $1.condition.specificity
            return a != b ? a < b : $0.createdAt < $1.createdAt
        }
        for rule in order where !unavailable.contains(rule.id) {
            guard let cover = cover(for: rule) else { continue }
            result[rule.id] = cover
            unavailable.insert(rule.id)
        }
        while let orphan = order.first(where: { result[$0.id] != nil && cover(for: $0) == nil }) {
            result[orphan.id] = nil
            unavailable.remove(orphan.id)
        }
        for rule in order where result[rule.id] != nil { result[rule.id] = cover(for: rule) }
        return result
    }

    func cover(for rule: Rule) -> UUID? {
        guard rule.exceptionForBlocklistID == nil, live.contains(where: { $0.id == rule.id }) else { return nil }
        return live.first { other in
            other.id != rule.id && !unavailable.contains(other.id) && ReferenceRuleAnalyzer.decidesAlike(other, rule)
                && Self.outlasts(other, rule) && appliesWherever(other, rule)
                && !interferes(between: rule, and: other) && !blocklistWouldWin(rule, other)
        }?.id
    }

    static func outlasts(_ cover: Rule, _ rule: Rule) -> Bool {
        switch (cover.lifetime, rule.lifetime) {
        case (.forever, _), (.untilRestart, .untilRestart), (.untilRestart, .untilLogout), (.untilLogout, .untilLogout): true
        case (.until(let end), .until(let ruleEnd)): end >= ruleEnd
        default: false
        }
    }

    private func appliesWherever(_ cover: Rule, _ rule: Rule) -> Bool {
        profiles.allSatisfy { !$0.enabledGroupIDs.contains(rule.groupID) || $0.enabledGroupIDs.contains(cover.groupID) }
    }

    private func interferes(between rule: Rule, and cover: Rule) -> Bool {
        live.contains { other in
            other.id != rule.id && other.action != rule.action && Self.mayOverlap(other, rule)
                && Self.ranks(rule, above: other) && Self.ranks(other, above: cover)
        }
    }

    private static func ranks(_ a: Rule, above b: Rule) -> Bool {
        if a.isPriority != b.isPriority { return a.isPriority }
        let x = a.condition.specificity, y = b.condition.specificity
        if x != y { return x > y }
        func rank(_ rule: Rule) -> Int { rule.action == .deny ? 3 : (rule.action == .ask ? (rule.blocksUnlessAllowed == true ? 2 : 1) : 0) }
        if rank(a) != rank(b) { return rank(a) > rank(b) }
        if a.createdAt != b.createdAt { return a.createdAt > b.createdAt }
        return a.id.uuidString > b.id.uuidString
    }

    private static func mayOverlap(_ a: Rule, _ b: Rule) -> Bool {
        let x = a.condition, y = b.condition
        if a.coversHelpers != true, b.coversHelpers != true,
           case .app(let first) = x.app, case .app(let second) = y.app, !first.isSameApp(as: second),
           !first.coversVersion(of: second), !second.coversVersion(of: first) { return false }
        switch (x.server, y.server) {
        case (.host(let h), .host(let g)) where h != g: return false
        case (.host(let h), .domain(let d)) where !DomainName.matches(host: h, domain: d): return false
        case (.domain(let d), .host(let h)) where !DomainName.matches(host: h, domain: d): return false
        case (.domain(let d), .domain(let e)) where !DomainName.matches(host: d, domain: e) && !DomainName.matches(host: e, domain: d):
            return false
        case (.cidr(let c), .cidr(let d)) where !c.covers(d) && !d.covers(c): return false
        default: break
        }
        if !x.port.covers(y.port), !y.port.covers(x.port), case .single = x.port, case .single = y.port { return false }
        if x.direction != .both, y.direction != .both, x.direction != y.direction { return false }
        return true
    }

    private func blocklistWouldWin(_ rule: Rule, _ cover: Rule) -> Bool {
        guard rule.action == .allow, !cover.isPriority, rule.condition.direction != .incoming else { return false }
        let hit: BlocklistIndex.Hit?
        switch rule.condition.server {
        case .any, .unsupported: return false
        case .group, .network, .regex: return true
        case .host(let name), .domain(let name):
            hit = IPAddress(name) == nil ? blocked.match(host: name, ip: nil) : blocked.match(host: nil, ip: name)
        case .cidr(let range): hit = blocked.match(host: nil, ip: range.network.description)
        }
        guard let hit else { return false }
        return !(hit.specificity > rule.condition.specificity) && hit.specificity > cover.condition.specificity
    }
}

extension PortMatcher {
    func covers(_ other: PortMatcher) -> Bool {
        switch (self, other) {
        case (.any, _): true
        case (.single(let a), .single(let b)): a == b
        case (.range(let lo, let hi), .single(let p)): (min(lo, hi)...max(lo, hi)).contains(p)
        case (.range(let lo, let hi), .range(let a, let b)): min(lo, hi) <= min(a, b) && max(lo, hi) >= max(a, b)
        default: false
        }
    }
}

extension CIDR {
    func covers(_ other: CIDR) -> Bool {
        other.network.bytes.count == network.bytes.count && prefixLength <= other.prefixLength && contains(other.network)
    }
}
