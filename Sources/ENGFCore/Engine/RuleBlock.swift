import Foundation

struct RulePlaces {
    static let missing = UInt32.max - 1
    static let always = UInt32.max

    var schedules: [UUID: UInt32] = [:], patterns: [String: UInt32] = [:]
    var hostGroups: [UUID: UInt32] = [:], portGroups: [UUID: UInt32] = [:], appGroups: [UUID: UInt32] = [:]
    var tags: [String: [UInt32]] = [:]

    init() {}

    init(appGroups groups: [AppGroup]) {
        appGroups = Self.numbered(groups.map(\.id))
        for (place, group) in groups.enumerated() { for tag in group.tags { tags[tag, default: []].append(UInt32(place)) } }
    }

    init(_ c: RuleEngine.Configuration, patterns used: [String]) {
        schedules = Self.numbered(c.schedules.map(\.id)); patterns = Self.numbered(used)
        hostGroups = Self.numbered(c.hostGroups.map(\.id)); portGroups = Self.numbered(c.portGroups.map(\.id))
        appGroups = Self.numbered(c.appGroups.map(\.id))
        for (place, group) in c.appGroups.enumerated() { for tag in AppGroup.normalizedTags(group.tags) { tags[tag, default: []].append(UInt32(place)) } }
    }

    private static func numbered<T: Hashable>(_ values: [T]) -> [T: UInt32] {
        Dictionary(values.enumerated().map { ($0.element, UInt32($0.offset)) }, uniquingKeysWith: { first, _ in first })
    }
}


extension RuleWire {
    mutating func configuration(_ c: RuleEngine.Configuration, _ places: RulePlaces, patterned: [Bool], isStrict: Bool) {
        settings(c, isStrict: isStrict)
        optional(c.order) { $0.list($1) { $0.identifier($1) } }
        optional(c.profile) { w, profile in
            w.action(profile.incomingDefault.action); w.optional(profile.trustsLocalNetwork) { $0.flag($1) }
            w.list(profile.enabledGroupIDs) { $0.identifier($1) }; w.list(profile.enabledBlocklistIDs) { $0.identifier($1) }
        }
        list(c.groups) { $0.identifier($1.id); $0.flag($1.isEnabled); $0.flag($1.id == ManagedSettings.groupID) }
        list(c.schedules) { $0.schedule($1) }
        list(c.portGroups) { $0.list($1.items) { $0.ports($1) } }
        list(zip(c.hostGroups, patterned).map { $0 }) { w, group in
            w.list(group.0.matchers) { $0.server($1, places) }
            w.optional(group.0.kind == .application && !group.0.ports.isEmpty ? group.0.portItems : nil) { $0.list($1) { $0.ports($1) } }
            w.flag(group.1)
        }
        list(c.appGroups) { $0.appGroup($1, schedule: $1.scheduleID, places) }
        list(c.blocklists) { w, list in
            w.identifier(list.id); w.byte(list.isEnabled ? 1 : list.isReportOnly ? 2 : 0); w.flag(list.scope != .allApps)
            w.schedule(c.listSchedules[list.id], places); w.schedule(c.listGroupSchedules?[list.id], places)
        }
        list(c.speedLimits) { $0.reference($1.app); $0.flag($1.isActive); $0.flag($1.includesOtherUDP) }
        count(places.patterns.count)
        list(c.rules) { $0.rule($1, places) }
    }

    private mutating func settings(_ c: RuleEngine.Configuration, isStrict: Bool) {
        flag(c.filterEnabled)
        optional(c.pause) { $0.optional($1.until) { $0.time($1) } }
        flag(c.lockdown); flag(c.monitorOnly); flag(isStrict); flag(c.callMode)
        list(c.callModeApps) { $0.reference($1) }
        list(c.dataLimited) { $0.reference($1) }
        optional(c.dataLimitUntil) { $0.time($1) }
        flag(c.vpnKillSwitch); flag(c.helpersAnyProgram)
        flag(c.allowIncomingFromLocalNetwork); action(c.mode.defaultAction)
        flag(c.blocklistsFollowAliases); flag(c.countsUnknownCountries); flag(c.routeViaVPN)
        optional(c.activeInterfaceKinds) { $0.byte($1.reduce(0) { $0 | 1 << $1.wireCode }) }
        list(c.localRanges.compactMap { CIDR($0.trimmingCharacters(in: .whitespaces)) }.filter(\.isAcceptableLocalRange)) { $0.range($1) }
    }

    private mutating func ports(_ item: PortGroup.Item) { number(item.low); number(item.high); byte(item.transport.wireCode) }

    mutating func schedule(_ schedule: Schedule) {
        byte(schedule.weekdays.reduce(0) { $0 | ((1...7).contains($1) ? 1 << UInt8($1 - 1) : 1 << 7) })
        list(schedule.windows) { $0.number(Int64($1.start)); $0.number(Int64($1.end)) }
    }
}


extension RuleWire {
    mutating func identifier(_ id: UUID) { withUnsafeBytes(of: id.uuid) { for part in $0 { byte(part) } } }

    fileprivate mutating func schedule(_ id: UUID?, _ places: RulePlaces) {
        number(id.map { places.schedules[$0] ?? RulePlaces.missing } ?? RulePlaces.always)
    }

    mutating func appGroup(_ group: AppGroup, schedule id: UUID?, _ places: RulePlaces) {
        schedule(id, places)
        list(group.members) { $0.reference($1) }
    }

    fileprivate mutating func server(_ server: ServerMatcher, _ places: RulePlaces) {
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
        case .unsupported: byte(11)
        }
    }

    mutating func rule(_ rule: Rule, _ places: RulePlaces) {
        identifier(rule.id); identifier(rule.groupID)
        flag(rule.isEnabled); action(rule.action)
        optional(rule.scheduledAction) { $0.action($1) }
        schedule(rule.scheduleID, places); schedule(rule.sectionScheduleID, places)
        if case .until(let end) = rule.lifetime { flag(true); time(end) } else { flag(false) }
        time(rule.createdAt)
        byte(rule.isManaged ? 2 : rule.isPriority ? 1 : 0); flag(rule.coversHelpers == true)
        switch rule.vpn { case nil: byte(0); case .required: byte(1); case .exempt: byte(2) }
        optional(rule.exitCountry) { $0.list($1.countries) { $0.text($1) }; $0.flag($1.whenUnknown == .allow) }
        flag(rule.extras?.isEmpty == false); flag(rule.blocksUnlessAllowed == true)
        byte(Self.relay(rule)); flag(rule.exceptionForBlocklistID != nil)
        flag(rule.notes == LocalModelLimit.mark); flag(rule.lifetime != .forever)
        condition(rule.condition, places)
    }

    private static func relay(_ rule: Rule) -> UInt8 {
        let isThroughVPN = if case .vpn? = rule.routeVia { true } else { false }
        return (rule.asksForRelay ? 1 : 0) | (rule.routeVia != nil && rule.routeIfUnavailable == .block ? 2 : 0) | (isThroughVPN ? 4 : 0)
    }

    mutating func condition(_ c: RuleCondition, _ places: RulePlaces) {
        switch c.app {
        case .any: byte(0)
        case .app(let ref): byte(1); reference(ref)
        case .group(let id): byte(2); number(places.appGroups[id] ?? .max)
        case .tag(let tag): byte(3); list(places.tags[tag] ?? []) { $0.number($1) }
        case .appleServices: byte(4)
        case .developer(let developer): byte(5); text(developer.teamID)
        }
        server(c.server, places)
        switch c.port {
        case .any: byte(0)
        case .single(let port): byte(1); number(port)
        case .range(let a, let b): byte(2); number(min(a, b)); number(max(a, b))
        case .group(let id): byte(3); number(places.portGroups[id] ?? .max)
        }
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
