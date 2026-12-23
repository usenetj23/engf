import ENGFRust
import Foundation

final class RuleCore: @unchecked Sendable {
    static let missing = UInt32.max - 1
    static let always = UInt32.max
    private static let mostApps = 1_024

    private let engine: RuleEngine
    private struct Expression {
        let regex: HostRegex
        let rules: [Rule]
    }

    private enum Purpose { case deciding, explaining }

    private let rules: OpaquePointer
    private let scheduleList: [Schedule]
    private let expressions: [Expression]
    private let inactive: [Rule]
    private let asksCountry: Bool
    private let asksExitCountry: Bool
    private let lock = NSLock()
    private var apps: [AppIdentity: [UInt8]] = [:]

    init?(_ engine: RuleEngine) {
        self.engine = engine
        let all = engine.ruleIndex.allRules
        scheduleList = Array(engine.schedules.values)
        var users: [String: [Rule]] = [:]
        for rule in all { if case .regex(let pattern) = rule.condition.server { users[pattern, default: []].append(rule) } }
        let groups = Dictionary(engine.configuration.groups.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        inactive = engine.configuration.rules.filter { !$0.isEnabled || !engine.activeGroupIDs.contains($0.groupID) }
        for rule in inactive { if case .regex(let pattern) = rule.condition.server, users[pattern] == nil { users[pattern] = [] } }
        let patterns = users.keys.filter { engine.compiledRegexes[$0] != nil }.sorted()
        expressions = patterns.compactMap { pattern in engine.compiledRegexes[pattern].map { Expression(regex: $0, rules: users[pattern] ?? []) } }
        asksCountry = all.contains { $0.condition.geo != .any }
        asksExitCountry = all.contains { $0.exitCountry != nil }
        let places = Places(schedules: Self.numbered(scheduleList.map(\.id)), patterns: Self.numbered(patterns),
                            hostGroups: Self.numbered(engine.configuration.hostGroups.map(\.id)),
                            appGroups: Self.numbered(engine.configuration.appGroups.map(\.id)))
        var wire = Self.block(engine, rules: all + inactive, places: places)
        wire.count(all.count)
        wire.raw((all + inactive).map { Self.heldOff($0, group: groups[$0.groupID], active: engine.activeGroupIDs) })
        guard let rules = wire.bytes.withUnsafeBufferPointer({ engf_rules_new($0.baseAddress, $0.count) }) else { return nil }
        self.rules = rules
    }

    deinit { engf_rules_free(rules) }

    private static func heldOff(_ rule: Rule, group: RuleGroup?, active: Set<UUID>) -> UInt8 {
        let byGroup: UInt8 = group?.isEnabled != true ? 2 : active.contains(rule.groupID) ? 0 : 4
        return (rule.isEnabled ? 0 : 1) | byGroup
    }

    func decide(_ request: ConnectionRequest, now: Date, isOpen: Bool = false) -> Verdict? {
        let positions = engine.positions
        let hit = engine.blocklistHit(for: request, now: now, rank: positions.map { positions in { positions[$0.listID] ?? .max } })
        let app = facts(about: request.app)
        let connection = connection(request, now: now, isOpen: isOpen, hit: hit)
        var decision = EngfDecision()
        let isDecided = app.withUnsafeBufferPointer { app in
            connection.bytes.withUnsafeBufferPointer { engf_rules_decide(rules, app.baseAddress, app.count, $0.baseAddress, $0.count, &decision) }
        }
        return isDecided ? verdict(decision, request: request, hit: hit) : nil
    }

    private func outcome(_ expression: Expression, _ host: String, _ request: ConnectionRequest) -> HostRegex.Outcome {
        let isAsked = expression.rules.contains { rule in
            if case .app(let ref) = rule.condition.app, ref.pinnedHash != nil { return true }
            var condition = rule.condition
            condition.server = .any
            condition.geo = .any
            return engine.matches(condition, request, action: .deny, helpers: rule.coversHelpers == true)
        }
        return isAsked ? expression.regex.outcome(host) : .no
    }

    private func facts(about app: AppIdentity) -> [UInt8] {
        if let known = lock.withLock({ apps[app] }) { return known }
        var wire = RuleWire(reserving: 256)
        wire.app(app)
        lock.withLock {
            if apps.count >= Self.mostApps { apps.removeAll() }
            apps[app] = wire.bytes
        }
        return wire.bytes
    }

    private func connection(_ r: ConnectionRequest, now: Date, isOpen: Bool = false, hit: BlocklistIndex.Hit? = nil,
                            for purpose: Purpose = .deciding, answers: [UInt8]? = nil) -> RuleWire {
        let asks = (country: asksCountry || (purpose == .explaining && inactive.contains { $0.condition.geo != .any }),
                    exit: asksExitCountry || (purpose == .explaining && inactive.contains { $0.exitCountry != nil }))
        var w = RuleWire(reserving: 192)
        w.optionalText(r.host)
        w.text(r.host.map(DomainName.normalize) ?? "")
        w.raw(r.ip.flatMap(IPAddress.init)?.bytes ?? [])
        w.number(r.servicePort); w.number(r.port)
        w.byte(r.transport.wireCode); w.flag(r.transport == .udp); w.flag(r.direction == .incoming)
        w.byte(r.interface.kind.wireCode); w.text(r.interface.name)
        w.flag(r.onLocalSubnet); w.flag(r.onLinkSubnet); w.flag(r.onSubnetBroadcast)
        w.optionalText(asks.country ? r.ip.flatMap { engine.countryLookup?($0)?.uppercased() } : nil)
        let exit = asks.exit ? engine.configuration.exitCountry(through: r.interface)?.uppercased() : nil
        w.optionalText(exit.flatMap { ExitCountryRule.isCode($0) ? $0 : nil })
        w.time(now); w.flag(isOpen)
        w.raw(scheduleList.map { $0.isActive(at: now) ? 1 : 0 })
        w.raw(answers ?? r.host.map { host in expressions.map { outcome($0, host, r).rawValue } } ?? [])
        w.optional(hit) { w, hit in
            w.byte(UInt8(clamping: hit.specificity.serverRank)); w.count(hit.specificity.serverDetail)
            w.number(engine.positions?[hit.listID].map { UInt32(clamping: $0) } ?? .max)
        }
        return w
    }
}


extension RuleCore {
    func applicable(_ request: ConnectionRequest, now: Date) -> [Rule]? {
        let all = engine.ruleIndex.allRules
        let connection = connection(request, now: now).bytes
        var isDone = false
        let found = facts(about: request.app).withUnsafeBufferPointer { app in
            [EngfApplying](unsafeUninitializedCapacity: all.count) { out, count in
                isDone = engf_engine_applying(rules, app.baseAddress, app.count, connection, connection.count, out.baseAddress, all.count, &count)
                count = isDone ? min(count, all.count) : 0
            }
        }
        return isDone ? found.compactMap { rule($0.index, doing: $0.action) } : nil
    }

    func namesServer(for app: AppIdentity, now: Date) -> Bool {
        let moment = connection(ConnectionRequest(app: app, host: nil, ip: nil, port: 0), now: now).bytes, app = facts(about: app)
        return engf_engine_names_server(rules, app, app.count, moment, moment.count)
    }

    func explain(_ request: ConnectionRequest, decider: UUID?, now: Date, limit: Int) -> [RuleExplanation] {
        let app = facts(about: request.app)
        var answers = [UInt8](repeating: 0, count: request.host == nil ? 0 : expressions.count)
        if let host = request.host, !expressions.isEmpty {
            let unanswered = connection(request, now: now, for: .explaining, answers: answers).bytes
            guard engf_engine_needed_expressions(rules, app, app.count, unanswered, unanswered.count, &answers, answers.count) else { return [] }
            for place in answers.indices where answers[place] != 0 { answers[place] = expressions[place].regex.outcome(host).rawValue }
        }
        let connection = connection(request, now: now, for: .explaining, answers: answers).bytes
        let id = decider.map { withUnsafeBytes(of: $0.uuid) { [UInt8]($0) } }
        let found = [EngfExplained](unsafeUninitializedCapacity: limit) { out, count in
            let isDone = engf_engine_explain(rules, app, app.count, connection, connection.count, id, out.baseAddress, limit, &count)
            count = isDone ? min(count, limit) : 0
        }
        return found.compactMap { found in
            guard let rule = rule(found.index, doing: found.action) else { return nil }
            let checks = RuleCheck.Kind.allCases.enumerated().compactMap { place, kind in
                found.asked >> place & 1 == 1 ? RuleCheck(kind, found.met >> place & 1 == 1) : nil
            }
            return RuleExplanation(rule: rule, checks: checks, decided: found.is_decider)
        }
    }

    private func rule(_ index: UInt32, doing code: UInt8) -> Rule? {
        let active = engine.ruleIndex.allRules, place = Int(index)
        guard place < active.count + inactive.count, let action = RuleAction(wireCode: code) else { return nil }
        var rule = place < active.count ? active[place] : inactive[place - active.count]
        rule.action = action
        return rule
    }
}


extension RuleCore {
    struct Places {
        var schedules: [UUID: UInt32] = [:], patterns: [String: UInt32] = [:], hostGroups: [UUID: UInt32] = [:], appGroups: [UUID: UInt32] = [:]
    }

    static func numbered<T: Hashable>(_ values: [T]) -> [T: UInt32] {
        Dictionary(values.enumerated().map { ($0.element, UInt32($0.offset)) }, uniquingKeysWith: { first, _ in first })
    }

    private static func block(_ engine: RuleEngine, rules: [Rule], places: Places) -> RuleWire {
        let c = engine.configuration
        var w = RuleWire(reserving: 1_024 + rules.count * 160)
        w.flag(c.filterEnabled)
        w.optional(c.pause) { $0.optional($1.until) { $0.time($1) } }
        w.flag(c.lockdown); w.flag(c.callMode)
        w.list(c.callModeApps) { $0.reference($1) }
        w.list(c.dataLimited) { $0.reference($1) }
        w.optional(c.dataLimitUntil) { $0.time($1) }
        w.flag(c.vpnKillSwitch); w.flag(c.helpersAnyProgram)
        w.flag(c.profile?.trustsLocalNetwork ?? c.allowIncomingFromLocalNetwork)
        w.action(c.profile?.incomingDefault.action ?? .allow); w.action(c.mode.defaultAction)
        w.flag(engine.positions != nil)
        w.optional(c.activeInterfaceKinds) { $0.byte($1.reduce(0) { $0 | 1 << $1.wireCode }) }
        w.list(engine.extraLocalRanges) { $0.range($1) }
        w.list(c.hostGroups) { w, group in
            w.list(engine.hostMatchers[group.id] ?? []) { $0.server($1, places) }
            w.optional(engine.hostPorts[group.id]) { $0.list($1) { $0.number($1.low); $0.number($1.high); $0.byte($1.transport.wireCode) } }
        }
        w.list(c.appGroups) { $0.appGroup($1, schedule: engine.appGroupSchedules[$1.id], places) }
        let tags = engine.tagGroups.mapValues { $0.compactMap { group in c.appGroups.firstIndex(of: group).map { UInt32($0) } } }
        w.list(rules) { $0.rule($1, places, tags: tags, position: engine.positions?[$1.id]) }
        return w
    }
}

extension RuleWire {
    fileprivate mutating func schedule(_ id: UUID?, _ places: RuleCore.Places) {
        number(id.map { places.schedules[$0] ?? RuleCore.missing } ?? RuleCore.always)
    }

    mutating func appGroup(_ group: AppGroup, schedule id: UUID?, _ places: RuleCore.Places) {
        schedule(id, places)
        list(group.members) { $0.reference($1) }
    }

    fileprivate mutating func server(_ server: ServerMatcher, _ places: RuleCore.Places) {
        let narrow = RuleCondition(server: server).specificity
        byte(UInt8(clamping: narrow.serverRank)); count(narrow.serverDetail)
        switch server {
        case .any: byte(0)
        case .host(let host): byte(1); text(DomainName.normalize(host))
        case .domain(let domain): byte(2); text(DomainName.normalize(domain))
        case .cidr(let cidr): byte(3); range(cidr)
        case .network(.localNetwork): byte(4)
        case .network(.multicast): byte(5)
        case .network(.broadcast): byte(6)
        case .network(.bonjour): byte(7)
        case .network(.onLink): byte(8)
        case .regex(let pattern): byte(9); number(places.patterns[pattern] ?? .max)
        case .group(let id): byte(10); number(places.hostGroups[id] ?? .max)
        case .unsupported: byte(10); number(UInt32.max)
        }
    }

    mutating func rule(_ rule: Rule, _ places: RuleCore.Places, tags: [String: [UInt32]], position: Int?) {
        let c = rule.condition, narrow = c.specificity
        withUnsafeBytes(of: rule.id.uuid) { for part in $0 { byte(part) } }
        action(rule.action)
        optional(rule.scheduledAction) { $0.action($1) }
        schedule(rule.scheduleID, places); schedule(rule.sectionScheduleID, places)
        if case .until(let end) = rule.lifetime { flag(true); time(end) } else { flag(false) }
        time(rule.createdAt)
        byte(rule.isManaged ? 2 : rule.isPriority ? 1 : 0); flag(rule.coversHelpers == true)
        switch rule.vpn { case nil: byte(0); case .required: byte(1); case .exempt: byte(2) }
        optional(rule.exitCountry) { $0.list($1.countries) { $0.text($1) }; $0.flag($1.whenUnknown == .allow) }
        number(position.map { UInt32(clamping: $0) } ?? .max)
        switch c.app {
        case .any: byte(0)
        case .app(let ref): byte(1); reference(ref)
        case .group(let id): byte(2); number(places.appGroups[id] ?? .max)
        case .tag(let tag): byte(3); list(tags[tag] ?? []) { $0.number($1) }
        case .appleServices: byte(4)
        case .developer(let developer): byte(5); text(developer.teamID)
        }
        server(c.server, places)
        switch c.port {
        case .any: flag(false)
        case .single(let port): flag(true); number(port); number(port)
        case .range(let a, let b): flag(true); number(min(a, b)); number(max(a, b))
        case .group: flag(true); number(UInt16.max); number(UInt16(0))
        }
        byte(UInt8(clamping: narrow.portRank)); byte(UInt8(clamping: narrow.appRank)); byte(UInt8(clamping: narrow.extras))
        byte(c.transport.wireCode)
        switch c.direction { case .outgoing: byte(0); case .incoming: byte(1); case .both: byte(2) }
        switch c.interface {
        case .any: byte(0)
        case .kind(let kind): byte(1); byte(kind.wireCode)
        case .named(let name): byte(2); text(name)
        }
        if c.geo == .any { flag(false) } else { flag(true); flag(c.geo.isExclusion); list(c.geo.codes) { $0.text($1.uppercased()) } }
        optional(c.via) { $0.reference($1) }
        flag(c.viaAnyDepth == true)
        optional(c.script) { $0.script($1) }
        optional(c.owner) { w, owner in
            if case .user(let id) = owner { w.flag(true); w.number(id) } else { w.flag(false) }
        }
        optional(c.whileInterface) { w, activity in
            switch activity {
            case .active(let kind): w.flag(true); w.byte(kind.wireCode)
            case .inactive(let kind): w.flag(false); w.byte(kind.wireCode)
            }
        }
        flag(c.verifiedOnly)
    }
}


extension RuleCore {
    private enum Cause: UInt8 {
        case filterOff, systemEssential, paused, callMode, dataLimit, outsideVPN, exitCountry, killSwitch, rule, lockdownRule
        case blocklist, localIncoming, lockdownIncoming, incomingDefault, lockdownLocal, lockdown, modeDefault
    }

    private func verdict(_ decision: EngfDecision, request: ConnectionRequest, hit: BlocklistIndex.Hit?) -> Verdict? {
        guard let cause = Cause(rawValue: decision.cause), let action = RuleAction(wireCode: decision.action) else { return nil }
        let cfg = engine.configuration
        let changed = decision.is_changed ? "The program changed since its rule was made. " : ""
        func verdict(_ source: Verdict.Source, _ reason: String) -> Verdict { Verdict(action: action, source: source, reason: reason) }
        switch cause {
        case .filterOff: return verdict(.filterDisabled, "Filter is off, connection not evaluated")
        case .systemEssential: return verdict(.systemEssential, "Network address setup by macOS, always allowed")
        case .paused:
            let until = cfg.pause?.until.map { "until " + $0.formatted(date: .omitted, time: .shortened) } ?? "until the Mac restarts"
            return verdict(.paused, "Protection is paused \(until), so every connection is allowed")
        case .callMode:
            guard cfg.callModeApps.indices.contains(Int(decision.index)) else { return nil }
            return verdict(.callMode, "Call or game mode is on: new connections of \(cfg.callModeApps[Int(decision.index)].name) are blocked until it ends")
        case .dataLimit:
            guard cfg.dataLimited.indices.contains(Int(decision.index)), let until = cfg.dataLimitUntil else { return nil }
            return verdict(.dataLimit, "Data limit reached: \(cfg.dataLimited[Int(decision.index)].name) used its daily data, new connections are blocked until \(until.formatted(date: .omitted, time: .shortened))")
        case .killSwitch: return verdict(.vpnKillSwitch, "VPN kill switch: this connection would not go through a VPN")
        case .outsideVPN, .exitCountry, .rule, .lockdownRule:
            return rule(decision.index, doing: decision.rule_action).flatMap { ruleVerdict(cause, rule: $0, action: action, request: request) }
        case .blocklist:
            guard let hit else { return nil }
            return verdict(.blocklist(id: hit.listID, entry: hit.entry), "Blocked by blocklist “\(engine.blocklistNames[hit.listID] ?? "blocklist")” (matches \(hit.entry))")
        case .localIncoming: return verdict(.localNetworkIncoming, "No rule matched: incoming connections from the local network are allowed")
        case .lockdownIncoming: return verdict(.lockdown, "Lockdown is on: incoming connections need an explicit Allow rule")
        case .incomingDefault:
            return verdict(.incomingDefault, changed + "No rule matched: incoming connections are \(action == .allow ? "allowed" : "denied") by default")
        case .lockdownLocal: return verdict(.lockdown, "Lockdown is on: the local network stays reachable")
        case .lockdown: return verdict(.lockdown, changed + "Lockdown is on: only connections with an Allow rule go through")
        case .modeDefault:
            let reason = switch cfg.mode {
            case .alert: "No rule matched: Alert Mode asks you"
            case .silentAllow: "No rule matched: Silent Allow lets it through"
            case .silentDeny: "No rule matched: Silent Deny blocks it"
            }
            return verdict(.modeDefault(cfg.mode), changed + reason)
        }
    }

    private func ruleVerdict(_ cause: Cause, rule: Rule, action: RuleAction, request: ConnectionRequest) -> Verdict {
        let groups = engine.configuration.appGroups
        switch cause {
        case .outsideVPN: return Verdict(action: action, source: .rule(rule.id), reason: "Only through VPN: \(rule.title(appGroups: groups))")
        case .exitCountry:
            let why = engine.configuration.exitCountry(through: request.interface).map { "the exit country is \(CountryCatalog.name(of: $0))" } ?? "the exit country is not known"
            return Verdict(action: action, source: .rule(rule.id),
                           reason: "Exit country: \(rule.title(appGroups: groups)) is allowed \(rule.exitCountry?.phrase ?? ""), \(why)")
        case .lockdownRule:
            return Verdict(action: action, source: .lockdown,
                           reason: "Lockdown is on: only Allow rules pass (“\(rule.title(appGroups: groups))” would have \(RuleEngine.done(rule.action)) it)")
        default: return Verdict(action: action, source: .rule(rule.id), reason: RuleEngine.reason(for: rule, appGroups: groups))
        }
    }
}
