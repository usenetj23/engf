import ENGFRust
import Foundation

final class RuleAnalysis: @unchecked Sendable {
    struct Circumstances {
        var groups: [RuleGroup] = []
        var profiles: [Profile] = []
        var blocked = BlocklistIndex(lists: [])
        var followsAliases = false
        var now = Date()
        var order: [UUID]?
        var appGroups: [AppGroup] = []
        var unusedAfterDays = 1
    }

    struct Relations {
        let overridden: Int
        let priority, broader, cover, conflict: Rule?
    }

    private let rules: [Rule]
    private let listsAbove: [UUID?]
    let analysis: OpaquePointer?

    init(_ rules: [Rule], in circumstances: Circumstances = Circumstances(), explained: Rule? = nil,
         state: (Rule) -> ProgramState = { _ in .present }) {
        let c = circumstances
        let position = Dictionary((c.order ?? []).enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: { first, _ in first })
        let listsAbove = rules.map { c.order == nil ? nil : Self.list(above: $0, position: position, blocked: c.blocked) }
        var writer = AnalysisWriter(rules: rules + (explained.map { [$0] } ?? []), circumstances: c)
        var w = RuleWire(reserving: 256 + rules.count * 320)
        w.time(c.now); w.number((Double(max(1, c.unusedAfterDays)) * 86_400).bitPattern)
        w.flag(c.order != nil); w.flag(!c.blocked.isEmpty)
        w.list(c.groups.filter(\.isEnabled)) { $0.number(writer.groups.number($1.id)) }
        w.list(c.profiles) { w, profile in w.list(profile.enabledGroupIDs) { $0.number(writer.groups.number($1)) } }
        w.list(rules.indices) { w, i in
            writer.write(rules[i], to: &w, state: state(rules[i]), position: position[rules[i].id], isBelowList: listsAbove[i] != nil)
        }
        w.optional(explained) { writer.write($1, to: &$0, state: .present, position: nil, isBelowList: false) }
        self.rules = rules
        self.listsAbove = listsAbove
        analysis = w.bytes.withUnsafeBufferPointer { engf_analysis_new($0.baseAddress, $0.count) }
    }

    deinit { engf_analysis_free(analysis) }

    func includes(_ broad: Int, _ narrow: Int) -> Bool { engf_analysis_includes(analysis, UInt32(broad), UInt32(narrow)) }
    func covers(_ broad: Int, _ narrow: Int) -> Bool { engf_analysis_covers(analysis, UInt32(broad), UInt32(narrow)) }

    func suggestions() -> [RuleSuggestion] { found(engf_analysis_suggestions) }
    func unreachable() -> [RuleSuggestion] { found(engf_analysis_unreachable) }

    func relations(of place: Int? = nil) -> Relations? {
        var found = EngfRelations()
        guard engf_analysis_explain(analysis, place.map { UInt32(clamping: $0) } ?? .max, &found) else { return nil }
        return Relations(overridden: Int(found.overridden), priority: rule(found.priority), broader: rule(found.broader),
                         cover: rule(found.cover), conflict: rule(found.conflict))
    }

    private func rule(_ place: UInt32) -> Rule? { rules.indices.contains(Int(place)) ? rules[Int(place)] : nil }

    private static let kinds: [RuleSuggestionKind] = [.redundant, .unreachable, .appMissing, .unused, .programChanged, .noIdentityCheck, .idlePriority]

    private func found(_ ask: (OpaquePointer?, UnsafeMutablePointer<EngfFinding>?, Int) -> Int) -> [RuleSuggestion] {
        let findings = [EngfFinding](unsafeUninitializedCapacity: rules.count) { $1 = min(rules.count, ask(analysis, $0.baseAddress, rules.count)) }
        return findings.compactMap { finding in
            guard let rule = rule(finding.rule), Self.kinds.indices.contains(Int(finding.kind)) else { return nil }
            let cover = finding.by_list ? (self.rule(finding.cover) == nil ? nil : listsAbove[Int(finding.cover)]) : self.rule(finding.cover)?.id
            return RuleSuggestion(ruleID: rule.id, kind: Self.kinds[Int(finding.kind)], coveredBy: cover)
        }
    }

    private static func list(above rule: Rule, position: [UUID: Int], blocked: BlocklistIndex) -> UUID? {
        guard rule.condition.direction == .outgoing, case .host(let name) = rule.condition.server else { return nil }
        let isAddress = IPAddress(name) != nil, own = position[rule.id] ?? .max
        let highest = blocked.match(host: isAddress ? nil : name, ip: isAddress ? name : nil, places: position)?.listID
        return highest.flatMap { (position[$0] ?? .max) < own ? $0 : nil }
    }
}

enum ProgramState { case present, missing, changed }

private struct Starter: Hashable { var program: AppRef; var anyDepth: Bool }

struct Numbering<Value: Hashable> {
    private var known: [Value: UInt32] = [:]

    mutating func number(_ value: Value) -> UInt32 {
        let next = UInt32(known.count) + 1
        if let number = known[value] { return number }
        known[value] = next
        return next
    }

    mutating func number(_ value: Value?) -> UInt32 { value.map { number($0) as UInt32 } ?? 0 }
}

private struct AnalysisWriter {
    var groups = Numbering<UUID>()
    private var extras = Numbering<RuleExtras>(), conditions = Numbering<RuleCondition>(), apps = Numbering<AppMatcher>()
    private var servers = Numbering<ServerMatcher>(), spellings = Numbering<String>(), interfaces = Numbering<InterfaceMatcher>()
    private var places = Numbering<GeoMatcher>(), starters = Numbering<Starter>(), scripts = Numbering<ScriptRef>()
    private var owners = Numbering<ProcessOwner>(), activities = Numbering<InterfaceActivity>()
    private let appGroups: [AppGroup]
    private let blocked: BlocklistIndex
    private let followsAliases: Bool
    private let namesVersions: Bool

    init(rules: [Rule], circumstances: RuleAnalysis.Circumstances) {
        appGroups = circumstances.appGroups
        blocked = circumstances.order == nil ? circumstances.blocked : BlocklistIndex(lists: [])
        followsAliases = circumstances.followsAliases
        namesVersions = rules.contains { rule in
            if case .app(let ref) = rule.condition.app { ref.path.map(VersionedPath.isPattern) ?? false } else { false }
        }
    }

    mutating func write(_ rule: Rule, to w: inout RuleWire, state: ProgramState, position: Int?, isBelowList: Bool) {
        w.identifier(rule.id)
        w.action(rule.action)
        w.optional(rule.scheduledAction) { $0.action($1) }
        w.flag(rule.isEnabled); w.number(groups.number(rule.groupID))
        switch rule.lifetime {
        case .forever: w.byte(0)
        case .untilQuit: w.byte(1)
        case .untilRestart: w.byte(2)
        case .untilLogout: w.byte(3)
        case .until(let end): w.byte(4); w.time(end)
        }
        w.time(rule.createdAt)
        w.optional(rule.lastMatchedAt) { $0.time($1) }
        w.flag(state == .missing); w.flag(state == .changed)
        w.flag(rule.isPriority); w.flag(rule.coversHelpers == true); w.flag(rule.exceptionForBlocklistID != nil)
        w.flag(rule.scheduleID != nil); w.flag(RuleAnalyzer.isScheduled(rule, appGroups))
        w.number(extras.number(rule.extras?.isEmpty == false ? rule.extras : nil))
        w.flag(rule.routeVia != nil || rule.serviceClass != nil)
        w.flag(rule.vpn != nil || rule.exitCountry != nil || rule.asksForRelay)
        w.number(position.map { UInt32(clamping: $0) } ?? .max)
        w.rank(rule.condition.specificity)
        condition(rule.condition, to: &w)
        w.optional(rule.action != .deny ? entry(for: rule.condition) : nil) { $0.rank($1) }
        w.flag(isBelowList); w.flag(rule.blocksUnlessAllowed == true)
    }

    private mutating func condition(_ c: RuleCondition, to w: inout RuleWire) {
        w.number(conditions.number(c)); w.number(apps.number(c.app))
        switch c.app {
        case .any: w.byte(0)
        case .app(let ref):
            w.byte(1); w.reference(ref)
            w.optionalText(namesVersions ? ref.path.flatMap(VersionedPath.pattern(for:)) : nil)
        case .appleServices: w.byte(2)
        case .developer(let developer): w.byte(3); w.text(developer.teamID)
        case .group, .tag: w.byte(4)
        }
        w.number(servers.number(c.server))
        switch c.server {
        case .any: w.byte(0)
        case .host(let host): w.byte(1); w.text(DomainName.normalize(host)); w.number(spellings.number(host.lowercased())); w.flag(IPAddress(host) != nil)
        case .domain(let domain): w.byte(2); w.text(DomainName.normalize(domain))
        case .cidr(let range): w.byte(3); w.range(range)
        case .group, .network, .regex: w.byte(4)
        case .unsupported: w.byte(5)
        }
        switch c.port {
        case .any: w.byte(0)
        case .single(let port): w.byte(1); w.number(port)
        case .range(let a, let b): w.byte(2); w.number(min(a, b)); w.number(max(a, b))
        case .group: w.byte(3)
        }
        w.byte(c.transport.wireCode)
        switch c.direction { case .outgoing: w.byte(0); case .incoming: w.byte(1); case .both: w.byte(2) }
        w.number(interfaces.number(c.interface == .any ? nil : c.interface)); w.number(places.number(c.geo == .any ? nil : c.geo))
        w.number(starters.number(c.via.map { Starter(program: $0, anyDepth: c.viaAnyDepth == true) })); w.number(scripts.number(c.script)); w.number(owners.number(c.owner)); w.number(activities.number(c.whileInterface))
        w.flag(c.verifiedOnly)
    }

    private func entry(for condition: RuleCondition) -> Specificity? {
        guard !blocked.isEmpty else { return nil }
        let others = strangers(to: condition.server, isIncoming: condition.direction == .incoming).filter { $0 <= condition.specificity }
        return ([ownEntry(for: condition)].compactMap(\.self) + others).max()
    }

    private func strangers(to server: ServerMatcher, isIncoming: Bool) -> [Specificity] {
        let isName = switch server {
        case .host(let name): IPAddress(name) == nil
        case .domain: true
        default: false
        }
        var found = followsAliases && !isIncoming ? [BlocklistIndex.aliasSpecificity] : []
        if isName, blocked.hasAddresses { found += [Self.host, Self.narrowestRange] }
        if !isName, !isIncoming, blocked.hasNames { found.append(Self.host) }
        return found
    }

    private static let host = Specificity(serverRank: 4, serverDetail: 0, portRank: 0, appRank: 0, extras: 0)
    private static let narrowestRange = Specificity(serverRank: 2, serverDetail: 128, portRank: 0, appRank: 0, extras: 0)

    private func ownEntry(for condition: RuleCondition) -> Specificity? {
        switch condition.server {
        case .host(let name) where IPAddress(name) != nil: return blocked.match(host: nil, ip: name)?.specificity
        case .host(let name), .domain(let name): return condition.direction == .incoming ? nil : blocked.match(host: name, ip: nil)?.specificity
        case .cidr(let range): return blocked.match(host: nil, ip: range.network.description)?.specificity
        default: return nil
        }
    }
}

extension RuleWire {
    fileprivate mutating func rank(_ s: Specificity) {
        byte(UInt8(clamping: s.serverRank)); count(s.serverDetail); byte(UInt8(clamping: s.portRank)); byte(UInt8(clamping: s.appRank)); byte(UInt8(clamping: s.extras))
    }
}
