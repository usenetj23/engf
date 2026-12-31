import Foundation
@testable import ENGFCore

struct ReferenceRuleFolding {
    private struct Key: Hashable {
        var condition: RuleCondition
        var action: RuleAction
        var groupID: UUID
        var section: UUID?
        var isUnapproved: Bool
        var notes: String
    }

    private let rules: [Rule]
    private let order: [UUID]?
    private let places: [UUID: Int]
    private let lists: [Int]
    private let hostGroups: [UUID: HostGroup]
    private let shared: Set<UUID>
    private let section: (Rule) -> UUID?
    private let isKept: (Rule) -> Bool

    init(rules: [Rule], order: [UUID]?, blocklists: Set<UUID>, hostGroups: [HostGroup],
                section: @escaping (Rule) -> UUID? = { _ in nil }, isKept: @escaping (Rule) -> Bool = { _ in false }) {
        self.rules = rules
        self.order = order
        let places = Dictionary((order ?? rules.map(\.id)).enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        self.places = places
        lists = blocklists.compactMap { places[$0] }
        self.hostGroups = Dictionary(hostGroups.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var seen = Set<UUID>(), shared = Set<UUID>()
        for id in rules.flatMap(\.objectIDs) where !seen.insert(id).inserted { shared.insert(id) }
        self.shared = shared
        self.section = section
        self.isKept = isKept
    }


    static func entry(for server: ServerMatcher) -> String? {
        let text: String? = switch server {
        case .host(let name): name
        case .domain(let name): "*." + name
        case .cidr(let range): range.description
        case .any, .group, .network, .regex, .unsupported: nil
        }
        return text.flatMap { HostGroup.matchers(for: $0) == [server] ? $0 : nil }
    }

    private func entries(of rule: Rule) -> [String]? {
        guard case .group(let id) = rule.condition.server else {
            return hostGroups[rule.id] == nil ? Self.entry(for: rule.condition.server).map { [$0] } : nil
        }
        guard id == rule.id, !shared.contains(id), let list = hostGroups[id], list.kind == .group, list.machineID == nil else { return nil }
        return list.entries
    }

    private static func isPlain(_ rule: Rule) -> Bool {
        rule.isEnabled && rule == Rule(id: rule.id, name: rule.name, notes: rule.notes, action: rule.action, condition: rule.condition,
                                       createdAt: rule.createdAt, modifiedAt: rule.modifiedAt, lastMatchedAt: rule.lastMatchedAt,
                                       matchCount: rule.matchCount, groupID: rule.groupID, sortOrder: rule.sortOrder,
                                       isUnapproved: rule.isUnapproved)
    }

    private static func withoutServer(_ condition: RuleCondition) -> RuleCondition {
        var condition = condition
        condition.server = .any
        guard case .app(var ref) = condition.app else { return condition }
        (ref.name, ref.letter, ref.tileHex) = ("", "", "")
        if ref.identifyBy == .signature, !ref.isSimulator { ref.path = nil }
        condition.app = .app(ref)
        return condition
    }

    static func holds(_ condition: RuleCondition, _ rule: Rule, in hostGroups: [HostGroup]) -> Bool {
        guard isPlain(rule), rule.condition.server == .group(rule.id), let entry = entry(for: condition.server),
              withoutServer(rule.condition) == withoutServer(condition),
              let list = hostGroups.first(where: { $0.id == rule.id }) else { return false }
        return list.entries.contains(entry)
    }

    private func key(of rule: Rule) -> Key? {
        guard Self.isPlain(rule), rule.name.isEmpty, rule.action == .allow || rule.action == .deny,
              case .app = rule.condition.app, !isKept(rule) else { return nil }
        return Key(condition: Self.withoutServer(rule.condition), action: rule.action, groupID: rule.groupID, section: section(rule),
                   isUnapproved: rule.isUnapproved, notes: rule.notes)
    }

    static func holds(_ rule: Rule, listedIn lists: [HostGroup], _ holder: Rule, in hostGroups: [HostGroup]) -> Bool {
        let own = rule.condition.server == .group(rule.id) ? lists.first { $0.id == rule.id }?.entries : nil
        guard let servers = own ?? entry(for: rule.condition.server).map({ [$0] }), !servers.isEmpty, holder.id != rule.id,
              holder.action == rule.action, isPlain(holder), holder.condition.server == .group(holder.id),
              withoutServer(holder.condition) == withoutServer(rule.condition),
              let list = hostGroups.first(where: { $0.id == holder.id }) else { return false }
        return Set(list.entries).isSuperset(of: servers)
    }

    static func hides(_ allow: Rule, _ rule: Rule, in hostGroups: [UUID: HostGroup]) -> Bool {
        guard allow.isEnabled, allow.action == .allow, rule.action == .deny || rule.action == .ask,
              allow.condition.server == .group(allow.id) || rule.condition.server == .group(rule.id) else { return false }
        var (broad, narrow) = (allow, rule)
        (broad.condition.server, narrow.condition.server, narrow.action) = (.any, .any, .allow)
        guard RuleAnalyzer.includes(broad, narrow) else { return false }
        func servers(_ rule: Rule) -> [ServerMatcher] {
            guard case .group(let id) = rule.condition.server else { return [rule.condition.server] }
            return hostGroups[id].map { $0.entries.flatMap(HostGroup.matchers(for:)) } ?? []
        }
        let blocked = servers(rule)
        return servers(allow).contains { one in blocked.contains { covers(one, $0) } }
    }

    private static func covers(_ broad: ServerMatcher, _ narrow: ServerMatcher) -> Bool {
        switch (broad, narrow) {
        case (.any, _): true
        case (.domain(let domain), .host(let name)), (.domain(let domain), .domain(let name)): DomainName.matches(host: name, domain: domain)
        case (.host(let one), .host(let other)): DomainName.normalize(one) == DomainName.normalize(other)
        case (.cidr(let one), .cidr(let other)): one.includes(other)
        default: broad == narrow
        }
    }

    static func standingForItsList(_ rule: Rule, in hostGroups: [HostGroup]) -> Rule {
        guard rule.condition.server == .group(rule.id), let list = hostGroups.first(where: { $0.id == rule.id }) else { return rule }
        let single = list.entries.flatMap(HostGroup.matchers(for:)).map { server -> Rule in
            var one = rule
            one.condition.server = server
            return one
        }
        let ranked = single.map { (rule: $0, specificity: $0.condition.specificity) }.sorted { $0.specificity < $1.specificity }.map(\.rule)
        return (rule.action == .deny ? ranked.last : ranked.first) ?? rule
    }


    func folds() -> [RuleFolding.Fold] {
        let listed = rules.filter { places[$0.id] != nil }.sorted { places[$0.id, default: 0] < places[$1.id, default: 0] }
        let guards = order == nil ? [] : listed
        var found: [Key: [RuleFolding.Fold]] = [:]
        var keepers: [Key] = []
        for rule in listed {
            guard let key = key(of: rule), let entries = entries(of: rule) else { continue }
            let taker = found[key, default: []].firstIndex { fold in
                fold.entries.count + entries.count <= HostGroup.maxEntries && canMove(rule, upTo: fold.keeper, past: guards)
            }
            if let taker {
                found[key]?[taker].others.append(rule.id)
                found[key]?[taker].entries += entries
            } else {
                if found[key] == nil { keepers.append(key) }
                found[key, default: []].append(RuleFolding.Fold(keeper: rule.id, others: [], entries: entries))
            }
        }
        return keepers.flatMap { found[$0] ?? [] }.filter { !$0.others.isEmpty }
            .map { RuleFolding.Fold(keeper: $0.keeper, others: $0.others, entries: Self.unique($0.entries)) }
            .sorted { places[$0.keeper, default: 0] < places[$1.keeper, default: 0] }
    }

    func fold(taking rule: Rule, decider: UUID?) -> RuleFolding.Fold? {
        guard let key = key(of: rule), let added = entries(of: rule) else { return nil }
        for keeper in rules where keeper.id != rule.id && keeper.groupID == rule.groupID {
            guard self.key(of: keeper) == key, let held = entries(of: keeper), held.count + added.count <= HostGroup.maxEntries,
                  decides(rule, at: keeper.id, before: decider) else { continue }
            return RuleFolding.Fold(keeper: keeper.id, others: [], entries: Self.unique(held + added))
        }
        return nil
    }

    private static func unique(_ entries: [String]) -> [String] {
        var seen = Set<String>()
        return entries.filter { seen.insert($0).inserted }
    }


    private func canMove(_ rule: Rule, upTo keeper: UUID, past guards: [Rule]) -> Bool {
        guard order != nil else { return true }
        guard let from = places[keeper], let to = places[rule.id] else { return false }
        return !lists.contains { from < $0 && $0 < to } && !guards.contains { other in
            guard let place = places[other.id], from < place, place < to else { return false }
            return decidesOtherwise(other, than: rule) && mayMeet(other, rule)
        }
    }

    private func decides(_ rule: Rule, at keeper: UUID, before decider: UUID?) -> Bool {
        guard order != nil else { return true }
        guard let place = places[keeper] else { return false }
        if let decider { guard let other = places[decider], place < other else { return false } }
        return !lists.contains { place < $0 } && !rules.contains { other in
            guard let below = places[other.id], place < below, decidesOtherwise(other, than: rule), mayMeet(other, rule) else { return false }
            return !RuleAnalyzer.includes(other, rule)
        }
    }

    func obstacle(to rule: Rule, movingAbove list: UUID, ignoring ignored: Set<UUID> = []) -> Rule? {
        guard let from = places[list], let to = places[rule.id] else { return nil }
        return rules.filter { other in
            guard let place = places[other.id], from < place, place < to, other.action != .pass, !ignored.contains(other.id) else { return false }
            let isConditional = other.vpn != nil || other.exitCountry != nil || other.routeVia != nil || other.scheduledAction != nil
            return (other.action != .allow || isConditional) && mayMeet(other, rule)
        }.min { places[$0.id] ?? 0 < places[$1.id] ?? 0 }
    }

    private func decidesOtherwise(_ other: Rule, than rule: Rule) -> Bool { other.action != rule.action || !Self.isPlain(other) }

    private func mayMeet(_ a: Rule, _ b: Rule) -> Bool {
        let (x, y) = (a.condition, b.condition)
        if x.direction != .both, y.direction != .both, x.direction != y.direction { return false }
        if x.transport != .any, y.transport != .any, x.transport != y.transport { return false }
        if case .single(let one) = x.port, case .single(let other) = y.port, one != other { return false }
        if a.coversHelpers != true, b.coversHelpers != true, case .app(let one) = x.app, case .app(let other) = y.app,
           one.identifyBy != .signature || (a.action == .allow && b.action == .allow), Self.areApart(one, other) { return false }
        guard let mine = matchers(of: x.server), let theirs = matchers(of: y.server) else { return true }
        return mine.contains { one in theirs.contains { !Self.areApart(one, $0) } }
    }

    private func matchers(of server: ServerMatcher) -> [ServerMatcher]? {
        switch server {
        case .host, .domain, .cidr: [server]
        case .group(let id): hostGroups[id].map { $0.entries.flatMap(HostGroup.matchers(for:)) }
        case .any, .network, .regex, .unsupported: nil
        }
    }

    private static func areApart(_ a: AppRef, _ b: AppRef) -> Bool {
        guard a.identifyBy == b.identifyBy else { return false }
        if a.identifyBy == .signature { return a.teamID != b.teamID }
        guard let one = a.path, let other = b.path, !VersionedPath.isPattern(one), !VersionedPath.isPattern(other) else { return false }
        return one != other
    }

    private static func areApart(_ a: ServerMatcher, _ b: ServerMatcher) -> Bool {
        switch (a, b) {
        case (.cidr(let one), .cidr(let other)): one.isApart(from: other)
        case (.host(let one), .host(let other)): DomainName.normalize(one) != DomainName.normalize(other)
        case (.host(let name), .domain(let domain)), (.domain(let domain), .host(let name)): !DomainName.matches(host: name, domain: domain)
        case (.domain(let one), .domain(let other)):
            !DomainName.matches(host: one, domain: other) && !DomainName.matches(host: other, domain: one)
        default: false
        }
    }
}
