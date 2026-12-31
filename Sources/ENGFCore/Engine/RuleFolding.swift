import ENGFRust
import Foundation

public struct RuleFolding {
    public struct Fold: Sendable, Hashable {
        public var keeper: UUID
        public var others: [UUID]
        public var entries: [String]
    }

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

    public init(rules: [Rule], order: [UUID]?, blocklists: Set<UUID>, hostGroups: [HostGroup],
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


    public static func entry(for server: ServerMatcher) -> String? {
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

    fileprivate static func isPlain(_ rule: Rule) -> Bool {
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

    public static func holds(_ condition: RuleCondition, _ rule: Rule, in hostGroups: [HostGroup]) -> Bool {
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

    public static func holds(_ rule: Rule, listedIn lists: [HostGroup], _ holder: Rule, in hostGroups: [HostGroup]) -> Bool {
        let own = rule.condition.server == .group(rule.id) ? lists.first { $0.id == rule.id }?.entries : nil
        guard let servers = own ?? entry(for: rule.condition.server).map({ [$0] }), !servers.isEmpty, holder.id != rule.id,
              holder.action == rule.action, isPlain(holder), holder.condition.server == .group(holder.id),
              withoutServer(holder.condition) == withoutServer(rule.condition),
              let list = hostGroups.first(where: { $0.id == holder.id }) else { return false }
        return Set(list.entries).isSuperset(of: servers)
    }

    public static func hiding(_ rule: Rule, among rules: [Rule], in hostGroups: [HostGroup]) -> Set<UUID> {
        let hasList = rule.condition.server == .group(rule.id)
        let rules = rules.filter { $0.isEnabled && $0.action == .allow && (hasList || $0.condition.server == .group($0.id)) }
        guard !rules.isEmpty else { return [] }
        let all = rules + [rule], table = FoldingTable(all, hostGroups: hostGroups), analysis = RuleAnalysis(all)
        return Set(rules.indices.lazy.filter { table.hides($0, rules.count, analysis) }.map { rules[$0].id })
    }

    public static func standingForItsList(_ rule: Rule, in hostGroups: [HostGroup]) -> Rule {
        guard rule.condition.server == .group(rule.id), let list = hostGroups.first(where: { $0.id == rule.id }) else { return rule }
        let single = list.entries.flatMap(HostGroup.matchers(for:)).map { server -> Rule in
            var one = rule
            one.condition.server = server
            return one
        }
        let ranked = single.map { (rule: $0, specificity: $0.condition.specificity) }.sorted { $0.specificity < $1.specificity }.map(\.rule)
        return (rule.action == .deny ? ranked.last : ranked.first) ?? rule
    }


    private func table(asking asked: Rule? = nil) -> FoldingTable {
        var kinds = Numbering<Key>()
        return FoldingTable(rules + (asked.map { [$0] } ?? []), hostGroups: Array(hostGroups.values), isOrdered: order != nil, blocklists: lists) { place, rule in
            let isAsked = place == rules.count
            guard isAsked || rule.id != asked?.id, let key = key(of: rule), let entries = entries(of: rule) else { return (isAsked ? nil : places[rule.id], nil, 0) }
            return (isAsked ? nil : places[rule.id], kinds.number(key), entries.count)
        }
    }

    public func folds() -> [Fold] {
        var found: [Fold] = []
        for taken in table().folds() {
            let keeper = rules[Int(taken.keeper)], other = rules[Int(taken.other)]
            if found.last?.keeper != keeper.id { found.append(Fold(keeper: keeper.id, others: [], entries: entries(of: keeper) ?? [])) }
            found[found.count - 1].others.append(other.id)
            found[found.count - 1].entries += entries(of: other) ?? []
        }
        return found.map { Fold(keeper: $0.keeper, others: $0.others, entries: Self.unique($0.entries)) }
    }

    public func fold(taking rule: Rule, decider: UUID?) -> Fold? {
        guard key(of: rule) != nil, let added = entries(of: rule) else { return nil }
        let analysis = order == nil ? nil : RuleAnalysis(rules + [rule])
        guard let place = table(asking: rule).taker(analysis, decider: decider.map { places[$0] }), let held = entries(of: rules[place]) else { return nil }
        return Fold(keeper: rules[place].id, others: [], entries: Self.unique(held + added))
    }

    private static func unique(_ entries: [String]) -> [String] {
        var seen = Set<String>()
        return entries.filter { seen.insert($0).inserted }
    }

    public func obstacle(to rule: Rule, movingAbove list: UUID, ignoring ignored: Set<UUID> = []) -> Rule? {
        guard let from = places[list], let to = places[rule.id] else { return nil }
        return table(asking: rule).obstacle(from: from, to: to, ignoring: rules.indices.filter { ignored.contains(rules[$0].id) }).map { rules[$0] }
    }
}

final class FoldingTable: @unchecked Sendable {
    private let folding: OpaquePointer?
    private let count: Int

    init(_ rules: [Rule], hostGroups: [HostGroup], isOrdered: Bool = false, blocklists: [Int] = [],
         standing: (Int, Rule) -> (place: Int?, kind: UInt32?, count: Int) = { _, _ in (nil, nil, 0) }) {
        var teams = Numbering<String>(), paths = Numbering<String>(), others = Numbering<ServerMatcher>()
        let named = Set(rules.compactMap { if case .group(let id) = $0.condition.server { id } else { nil } })
        var listed: [HostGroup] = [], listPlaces: [UUID: Int] = [:]
        for group in hostGroups where named.contains(group.id) && listPlaces[group.id] == nil {
            listPlaces[group.id] = listed.count
            listed.append(group)
        }
        var w = RuleWire(reserving: 256 + rules.count * 80)
        w.flag(isOrdered)
        w.list(blocklists) { $0.count($1) }
        w.list(listed) { w, group in w.list(group.entries) { $0.text($1) } }
        w.list(Array(rules.enumerated())) { w, item in
            let (rule, c) = (item.element, item.element.condition), own = standing(item.offset, rule)
            w.number(own.place.map { UInt32(clamping: $0) } ?? .max); w.number(own.kind ?? .max); w.count(own.count)
            w.action(rule.action)
            w.flag(RuleFolding.isPlain(rule)); w.flag(rule.isEnabled); w.flag(rule.coversHelpers == true)
            w.flag(rule.vpn != nil || rule.exitCountry != nil || rule.routeVia != nil || rule.scheduledAction != nil)
            w.flag(c.server == .group(rule.id))
            switch c.direction { case .outgoing: w.byte(0); case .incoming: w.byte(1); case .both: w.byte(2) }
            w.byte(c.transport.wireCode)
            w.optional({ if case .single(let port) = c.port { port } else { nil } }()) { $0.number($1) }
            switch c.app {
            case .app(let ref) where ref.identifyBy == .signature: w.byte(1); w.number(teams.number(ref.teamID) as UInt32)
            case .app(let ref):
                w.byte(2)
                w.optional(ref.path.flatMap { VersionedPath.isPattern($0) ? nil : $0 }) { $0.number(paths.number($1) as UInt32) }
            default: w.byte(0)
            }
            switch c.server {
            case .any: w.byte(0)
            case .host(let name): w.byte(2); w.byte(0); w.text(DomainName.normalize(name))
            case .domain(let name): w.byte(2); w.byte(1); w.text(DomainName.normalize(name))
            case .cidr(let range): w.byte(2); w.byte(2); w.range(range)
            case .group(let id): if let place = listPlaces[id] { w.byte(3); w.count(place) } else { w.byte(4) }
            case .network, .regex, .unsupported: w.byte(1); w.number(others.number(c.server) as UInt32)
            }
        }
        folding = w.bytes.withUnsafeBufferPointer { engf_folding_new($0.baseAddress, $0.count) }
        count = rules.count
        assert(folding != nil, "the library does not take the rules to fold")
    }

    deinit { engf_folding_free(folding) }

    func folds() -> [EngfTaken] {
        [EngfTaken](unsafeUninitializedCapacity: count) { $1 = min(count, engf_folding_folds(folding, $0.baseAddress, count)) }
    }

    func taker(_ analysis: RuleAnalysis?, decider: Int??) -> Int? {
        let place = decider.flatMap(\.self).map { UInt32(clamping: $0) } ?? .max
        return found(engf_folding_taker(folding, analysis?.analysis, decider != nil, place))
    }

    func obstacle(from: Int, to: Int, ignoring ignored: [Int]) -> Int? {
        let ignored = ignored.map { UInt32(clamping: $0) }
        return found(engf_folding_obstacle(folding, UInt32(clamping: from), UInt32(clamping: to), ignored, ignored.count))
    }

    func hides(_ allow: Int, _ rule: Int, _ analysis: RuleAnalysis) -> Bool {
        engf_folding_hides(folding, analysis.analysis, UInt32(clamping: allow), UInt32(clamping: rule))
    }

    private func found(_ place: UInt32) -> Int? { place == .max ? nil : Int(place) }
}
