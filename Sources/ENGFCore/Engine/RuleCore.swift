import ENGFRust
import Foundation

final class RuleCore: @unchecked Sendable {
    let configuration: RuleEngine.Configuration
    let traits: Traits

    let rules: OpaquePointer
    private let expressions: [HostRegex]
    private let countryLookup: (@Sendable (String) -> String?)?
    private let patterns: [BytePatternObject?]
    private let shelves: [[Shelf?]]
    private let asksExitCountry: Bool

    private static let mostApps = 1_024
    private let lock = NSLock()
    private var apps: [AppIdentity: [UInt8]] = [:]

    struct Shelf { let index: BlocklistIndex; let lists: [Int] }

    struct Traits: OptionSet {
        let rawValue: UInt32
        static let relays = Traits(rawValue: 1), killSwitchRoutes = Traits(rawValue: 2), vpnRoutes = Traits(rawValue: 4)
        static let asksStarter = Traits(rawValue: 8), asksAncestors = Traits(rawValue: 16)
    }

    init?(_ given: RuleEngine.Configuration, countryLookup: (@Sendable (String) -> String?)?, isStrict: Bool = false, altering: (([UInt8]) -> [UInt8])? = nil,
          alteringRoutes: (([UInt8]) -> [UInt8])? = nil) {
        var used: [String] = []
        for rule in given.rules { if case .regex(let pattern) = rule.condition.server { used.append(pattern) } }
        used = Set(used).sorted()
        patterns = given.hostGroups.map(Self.patterns)
        var wire = RuleWire(reserving: 1_024 + given.rules.count * 160)
        wire.configuration(given, RulePlaces(given, patterns: used), patterned: patterns.map { $0 != nil }, isStrict: isStrict)
        let block = altering?(wire.bytes) ?? wire.bytes
        guard let rules = block.withUnsafeBufferPointer({ engf_rules_new($0.baseAddress, $0.count) }) else { return nil }
        var routes = RuleWire(reserving: 64 + given.rules.count * 2)
        routes.routes(given)
        let asked = alteringRoutes?(routes.bytes) ?? routes.bytes
        guard asked.withUnsafeBufferPointer({ engf_rules_set_routes(rules, $0.baseAddress, $0.count) }) else {
            engf_rules_free(rules)
            return nil
        }
        self.rules = rules
        self.countryLookup = countryLookup
        expressions = used.map(HostRegex.init)
        asksExitCountry = given.rules.contains { $0.exitCountry != nil }
        traits = Traits(rawValue: engf_rules_traits(rules))
        shelves = [false, true].map { Self.shelves(rules, given.blocklists, reported: $0) }
        var configuration = given
        configuration.rules = Self.expanded(given.rules, rules)
        self.configuration = configuration
    }

    deinit { engf_rules_free(rules) }

    func moved(since: Date, in zone: TimeZone, now: Date) -> RuleEngine.Moved {
        func moment(_ date: Date, _ zone: TimeZone) -> EngfCalendarMoment {
            let clock = configuration.schedules.isEmpty ? nil : Schedule.clock(at: date, in: zone)
            return EngfCalendarMoment(time: date.timeIntervalSinceReferenceDate, is_known: clock != nil, weekday: clock?.weekday ?? 0, minute: clock?.minute ?? 0)
        }
        return RuleEngine.Moved(rawValue: engf_rules_moved(rules, moment(since, zone), moment(now, .current)))
    }

    private static func patterns(of group: HostGroup) -> BytePatternObject? {
        guard group.kind == .application, !group.patterns.isEmpty, group.patterns.count <= BytePattern.maximumPerObject else { return nil }
        let compiled = group.patterns.compactMap(\.compiled)
        return compiled.count == group.patterns.count ? BytePatternObject(name: group.name, patterns: compiled) : nil
    }

    private static func expanded(_ given: [Rule], _ rules: OpaquePointer) -> [Rule] {
        guard given.contains(where: { if case .group = $0.condition.port { true } else { false } }) else { return given }
        let count = engf_rules_copies(rules, nil, 0)
        let copies = [EngfRuleCopy](unsafeUninitializedCapacity: count) { $1 = min(count, engf_rules_copies(rules, $0.baseAddress, count)) }
        return copies.map { copy in
            var rule = given[Int(copy.source)]
            guard copy.is_from_group else { return rule }
            rule.condition.port = PortGroup.Item(low: copy.low, high: copy.high, transport: .any).matcher
            rule.condition.transport = TransportMatcher(wireCode: copy.transport) ?? rule.condition.transport
            return rule
        }
    }

    private static func shelves(_ rules: OpaquePointer, _ lists: [Blocklist], reported: Bool) -> [Shelf?] {
        let count = engf_rules_slots(rules, reported, nil, 0)
        let slots = [EngfListSlot](unsafeUninitializedCapacity: count) { $1 = min(count, engf_rules_slots(rules, reported, $0.baseAddress, count)) }
        var found: [Shelf?] = []
        for slot in slots where Int(slot.index) >= found.count {
            found += [Shelf?](repeating: nil, count: Int(slot.index) - found.count)
            let numbers = slots.filter { $0.index == slot.index }.map { Int($0.list) }
            let index = BlocklistIndexCache.shared.index(for: numbers.map { lists[$0] })
            index.withHandle { _ = engf_rules_set_index(rules, reported, Int(slot.index), $0) }
            found.append(Shelf(index: index, lists: numbers))
        }
        return found
    }
}


extension RuleCore {
    private struct Context {
        let core: Unmanaged<RuleCore>
        let request: UnsafePointer<ConnectionRequest>
        let budget: UnsafeMutablePointer<ExpressionBudget>

        static func read(_ context: UnsafeRawPointer?) -> (core: RuleCore, request: ConnectionRequest, budget: UnsafeMutablePointer<ExpressionBudget>)? {
            context.map { $0.assumingMemoryBound(to: Context.self).pointee }.map { ($0.core.takeUnretainedValue(), $0.request.pointee, $0.budget) }
        }
    }

    private static let askExpression: @convention(c) (UnsafeRawPointer?, UInt32, UInt32) -> UInt8 = { context, expression, name in
        guard let (core, request, budget) = Context.read(context), let host = request.host, core.expressions.indices.contains(Int(expression)) else { return 0 }
        guard name > 0 else { return budget.pointee.run(core.expressions[Int(expression)], on: DomainName.normalize(host)).rawValue }
        guard let aliases = request.aliases[host], aliases.indices.contains(Int(name) - 1) else { return 0 }
        return budget.pointee.run(core.expressions[Int(expression)], on: DomainName.normalize(aliases[Int(name) - 1])).rawValue
    }

    private static let askCountry: @convention(c) (UnsafeRawPointer?, UnsafeMutablePointer<UInt8>, Int) -> Int = { context, out, capacity in
        guard let (core, request, _) = Context.read(context), let code = request.ip.flatMap({ core.countryLookup?($0) }) else { return 0 }
        let bytes = RuleWire.composed(code.uppercased())
        guard bytes.count <= capacity else { return 0 }
        for (place, byte) in bytes.enumerated() { out[place] = byte }
        return bytes.count
    }

    func exitCountry(through interface: NetworkInterface) -> String? {
        guard asksExitCountry else { return nil }
        let code = configuration.exitCountry(through: interface)?.uppercased()
        return code.flatMap { ExitCountryRule.isCode($0) ? $0 : nil }
    }

    func asking<R>(_ request: ConnectionRequest, now: Date, in zone: TimeZone? = nil, isOpen: Bool = false, pastPause: Bool = false, _ body: (UnsafePointer<EngfAsked>) -> R) -> R {
        let exit = exitCountry(through: request.interface)
        let clock = configuration.schedules.isEmpty ? nil : zone.map { Schedule.clock(at: now, in: $0) } ?? Schedule.clock(at: now)
        let connection = Self.connection(request, now: now, clock: clock, exit: exit, isOpen: isOpen, pastPause: pastPause)
        var budget = ExpressionBudget()
        return withUnsafePointer(to: request) { request in
            withUnsafeMutablePointer(to: &budget) { budget in
                withUnsafePointer(to: Context(core: .passUnretained(self), request: request, budget: budget)) { context in
                    let asker = EngfAsker(context: context, expression: Self.askExpression, country: Self.askCountry)
                    return Self.asked(facts(about: request.pointee.app), connection.bytes, asker, body)
                }
            }
        }
    }

    private static func asked<R>(_ app: [UInt8], _ connection: [UInt8], _ asker: EngfAsker, _ body: (UnsafePointer<EngfAsked>) -> R) -> R {
        app.withUnsafeBufferPointer { app in
            connection.withUnsafeBufferPointer { connection in
                withUnsafePointer(to: EngfAsked(app: app.baseAddress, app_length: app.count, connection: connection.baseAddress, connection_length: connection.count, asker: asker), body)
            }
        }
    }

    private func facts(about app: AppIdentity) -> [UInt8] {
        if let known = lock.withLock({ apps[app] }) { return known }
        let bytes = RuleWire.written { $0.app(app) }.bytes
        lock.withLock {
            if apps.count >= Self.mostApps { apps.removeAll() }
            apps[app] = bytes
        }
        return bytes
    }

    private static func connection(_ r: ConnectionRequest, now: Date, clock: Schedule.Clock?, exit: String?, isOpen: Bool, pastPause: Bool = false) -> RuleWire {
        var w = RuleWire(reserving: 192)
        w.optionalText(r.host)
        w.text(r.host.map(DomainName.normalize) ?? "")
        w.raw(r.ip.flatMap(IPAddress.init)?.bytes ?? [])
        w.number(r.servicePort); w.number(r.port)
        w.byte(r.transport.wireCode); w.flag(r.transport == .udp); w.flag(r.direction == .incoming)
        w.byte(r.interface.kind.wireCode); w.text(r.interface.name)
        w.flag(r.onLocalSubnet); w.flag(r.onLinkSubnet); w.flag(r.onSubnetBroadcast)
        w.optionalText(exit)
        w.time(now); w.flag(isOpen); w.flag(r.isRelayed); w.flag(pastPause)
        w.list(r.aliases.isEmpty ? [] : r.host.flatMap { r.aliases[$0] } ?? []) { $0.text($1); $0.text(DomainName.normalize($1)) }
        w.optional(clock) { $0.byte($1.weekday); $0.number($1.minute) }
        return w
    }
}


extension RuleCore {
    struct Applying {
        let rule: Rule
        let position: UInt32
        let specificity: Specificity
        let onlyBinds: Bool
    }

    private enum Query: UInt8 { case applying, extras, patterns, speedLimit, namingServer, denyingAll }

    private static let usualFinds = 32

    func decide(_ request: ConnectionRequest, now: Date, isOpen: Bool = false, pastPause: Bool = false) -> Verdict? {
        var decision = EngfDecision()
        return asking(request, now: now, isOpen: isOpen, pastPause: pastPause) { engf_rules_decide(rules, $0, &decision) } ? verdict(decision, request: request) : nil
    }

    func cuts(_ request: ConnectionRequest, after old: RuleCore, now: Date) -> Bool {
        let before = Date(timeIntervalSinceReferenceDate: engf_rules_last_moment(old.rules, now.timeIntervalSinceReferenceDate))
        return asking(request, now: now, isOpen: true) { asked in
            old.asking(request, now: before, isOpen: true) { engf_rules_cuts(rules, asked, old.rules, $0) }
        }
    }

    func schedulesCut(_ request: ConnectionRequest, since: Date, in zone: TimeZone, now: Date) -> Bool {
        asking(request, now: now) { asked in asking(request, now: since, in: zone, pastPause: true) { engf_rules_schedule_cuts(rules, asked, $0) } }
    }

    private func find(_ query: Query, _ request: ConnectionRequest, now: Date) -> [EngfFoundRule] {
        asking(request, now: now) { asked in
            func found(room: Int) -> (all: [EngfFoundRule], count: Int) {
                var count = 0
                let all = [EngfFoundRule](unsafeUninitializedCapacity: room) { out, filled in
                    filled = engf_rules_find(rules, query.rawValue, asked, out.baseAddress, room, &count) ? min(count, room) : 0
                }
                return (all, count)
            }
            let first = found(room: Self.usualFinds)
            return first.count > Self.usualFinds ? found(room: first.count).all : first.all
        }
    }

    private static func moment(for app: AppIdentity = AppIdentity(name: "", path: "", signing: .adHoc)) -> ConnectionRequest {
        ConnectionRequest(app: app, host: nil, ip: nil, port: 0)
    }

    func applying(_ request: ConnectionRequest, now: Date) -> [Applying] {
        find(.applying, request, now: now).compactMap { found in
            rule(found.place, doing: found.action).map {
                Applying(rule: $0, position: found.position,
                         specificity: Specificity(serverRank: Int(found.server_rank), serverDetail: Int(found.server_detail), portRank: Int(found.port_rank),
                                                  appRank: Int(found.app_rank), extras: Int(found.extras)), onlyBinds: found.only_binds)
            }
        }
    }

    func withExtras(_ request: ConnectionRequest, now: Date) -> [Rule] {
        find(.extras, request, now: now).compactMap { rule($0.place, doing: $0.action) }
    }

    func bytePatterns(_ request: ConnectionRequest, now: Date) -> [BytePatternObject] {
        guard patterns.contains(where: { $0 != nil }) else { return [] }
        return Set(find(.patterns, request, now: now).compactMap { patterns[Int($0.place)] }).sorted { $0.name < $1.name }
    }

    func speedLimit(_ request: ConnectionRequest) -> SpeedLimit? {
        guard !configuration.speedLimits.isEmpty else { return nil }
        return find(.speedLimit, request, now: .distantPast).first.map { configuration.speedLimits[Int($0.place)] }
    }

    func namesServer(for app: AppIdentity, now: Date) -> Bool { !find(.namingServer, Self.moment(for: app), now: now).isEmpty }

    func denyingAll(at now: Date) -> Rule? { find(.denyingAll, Self.moment(), now: now).first.flatMap { rule($0.place, doing: $0.action) } }

    func requiresAllow(_ id: UUID) -> Bool { withUnsafeBytes(of: id.uuid) { engf_rules_needs_allow(rules, $0.bindMemory(to: UInt8.self).baseAddress!) } }

    func names(_ matcher: AppMatcher, _ app: AppIdentity, action: RuleAction) -> Bool {
        let condition = RuleWire.written { $0.condition(RuleCondition(app: matcher), RulePlaces(configuration, patterns: [])) }
        return condition.read { block, length in
            facts(about: app).withUnsafeBufferPointer { engf_rules_names_program(rules, block, length, action.wireCode, $0.baseAddress, $0.count) }
        }
    }

    func explain(_ request: ConnectionRequest, decider: UUID?, now: Date, limit: Int) -> [RuleExplanation] {
        let id = decider.map { withUnsafeBytes(of: $0.uuid) { [UInt8]($0) } }
        let found = asking(request, now: now) { asked in
            [EngfExplained](unsafeUninitializedCapacity: limit) { out, filled in
                var count = 0
                filled = engf_rules_explain(rules, asked, id, out.baseAddress, limit, &count) ? min(count, limit) : 0
            }
        }
        return found.compactMap { found in
            guard let rule = rule(found.index, doing: found.action) else { return nil }
            let checks = RuleCheck.Kind.allCases.enumerated().compactMap { place, kind in
                found.asked >> place & 1 == 1 ? RuleCheck(kind, found.met >> place & 1 == 1) : nil
            }
            return RuleExplanation(rule: rule, checks: checks, decided: found.is_decider, givesWay: found.gives_way)
        }
    }

    func rule(_ place: UInt32, doing code: UInt8) -> Rule? {
        guard configuration.rules.indices.contains(Int(place)), let action = RuleAction(wireCode: code) else { return nil }
        var rule = configuration.rules[Int(place)]
        rule.action = action
        return rule
    }

    func firstIndex() -> BlocklistIndex? { shelves[0].first??.index }

    func hit(_ decision: EngfDecision, reported: Bool, host: String?, aliases: [String: [String]]) -> (list: Blocklist, entry: String, alias: String?)? {
        let shelves = shelves[reported ? 1 : 0]
        guard shelves.indices.contains(Int(decision.index)), let shelf = shelves[Int(decision.index)], shelf.lists.indices.contains(Int(decision.list)),
              let entry = shelf.index.entry(Int(decision.entry), of: Int(decision.list)) else { return nil }
        let alias = decision.alias == 0 ? nil : host.flatMap { aliases[$0] }.flatMap { $0.indices.contains(Int(decision.alias) - 1) ? $0[Int(decision.alias) - 1] : nil }
        return (configuration.blocklists[shelf.lists[Int(decision.list)]], entry, alias)
    }

    static func strict(_ request: ConnectionRequest, _ configuration: RuleEngine.Configuration, now: Date) -> EngfDecision {
        let connection = connection(request, now: now, clock: nil, exit: nil, isOpen: false)
        let end = configuration.pause?.until?.timeIntervalSinceReferenceDate
        let switches = EngfSwitches(filters: configuration.filterEnabled, lockdown: configuration.lockdown, only_monitors: configuration.monitorOnly,
                                    is_paused: configuration.pause != nil, has_pause_end: end != nil, pause_end: end ?? 0)
        return asked(RuleWire.written { $0.app(request.app) }.bytes, connection.bytes, EngfAsker()) {
            engf_rules_strict(switches, $0)
        }
    }
}
