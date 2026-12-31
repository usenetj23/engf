import Foundation
import ENGFCore

struct ShortRuleContext {
    var application: (String) -> AppRef?
    var script: (String) -> ScriptRef? = { ScriptRef.file(at: $0) }
    var codeHash: (String) -> String? = AppIdentityResolver.codeHash(executablePath:)
    var appGroups: [AppGroup] = []
    var hostGroups: [HostGroup] = []
    var portGroups: [PortGroup] = []
    var schedules: [Schedule] = []
    var groups: [RuleGroup] = []
    var thisMac = ""
    var isTopToBottom = false
    var userID: UInt32 = getuid()
    var now = Date()
    var newSchedule: ((Set<Int>, [Schedule.Window]) -> Schedule)?

    private static let fields: Set<String> = [
        "action", "blockUnlessAllowed", "lifetime", "until", "schedule", "days", "hours", "duringSchedule", "enabled", "priority",
        "app", "appGroup", "tag", "appleServices", "developer", "identifyBy", "anyVersion", "allowUpdates", "includeHelpers",
        "verifiedDevelopersOnly", "runBy", "script", "startedBy", "throughOthers",
        "direction", "domain", "host", "address", "network", "hostGroup", "port", "portGroup", "protocol", "vpn",
        "interface", "interfaceName", "countries", "exceptCountries",
        "group", "onlyThisMac", "name", "notes", "notify", "sound", "capture", "addServerTo", "addApplicationTo",
    ]

    private static let lifetimes: [String: RuleDraft.LifetimeChoice] = [
        "forever": .forever, "untilQuit": .untilQuit, "untilLogout": .untilLogout, "untilRestart": .untilRestart,
        "1m": .duration(.minute1), "5m": .duration(.minutes5), "10m": .duration(.minutes10),
        "15m": .duration(.minutes15), "30m": .duration(.minutes30), "1h": .duration(.hour), "2h": .duration(.hours2),
        "24h": .duration(.day), "1w": .duration(.week), "30d": .duration(.days30),
    ]

    func rule(from object: [String: Any]) throws -> Rule {
        if let unknown = object.keys.filter({ !Self.fields.contains($0) }).min() {
            throw RulePaste.Failure(tr("unknown field “\(unknown)”"))
        }
        let fields = Fields(object: object)
        var draft = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(), groupID: UUID()))
        draft.codeHash = codeHash
        try readAction(fields, into: &draft)
        try readApplication(fields, into: &draft)
        try readConnection(fields, into: &draft)
        try readDetails(fields, into: &draft)

        switch draft.build(now: now) {
        case .failure(let errors): throw RulePaste.Failure(errors.messages.joined(separator: " "))
        case .success(let rule):
            if let issue = RuleValidator.validate(rule).first { throw RulePaste.Failure(issue) }
            return rule
        }
    }


    private func readAction(_ fields: Fields, into draft: inout RuleDraft) throws {
        let actions: [String: RuleAction] = ["allow": .allow, "deny": .deny, "ask": .ask, "continue": .pass]
        guard let action = try fields.choice("action", actions) else { throw RulePaste.Failure(tr("“action” is missing")) }
        draft.action = action

        try fields.atMostOne(["lifetime", "until"])
        if let lifetime = try fields.choice("lifetime", Self.lifetimes) { draft.lifetime = lifetime }
        if let written = try fields.text("until") {
            guard let date = Self.date(written) else {
                throw RulePaste.Failure(tr("“until” must be a date such as 2030-01-31 18:00"))
            }
            draft.lifetime = .until
            draft.untilDate = date
        }

        if let name = try fields.text("schedule") {
            draft.scheduleID = try find(name, in: schedules, .schedule, \.name).id
        }
        if fields.has("days") || fields.has("hours") {
            guard !fields.has("schedule") else { throw RulePaste.Failure(tr("give “schedule”, or “days” and “hours”")) }
            guard let days = ControlValues.weekdays(try fields.text("days") ?? "all"),
                  let hours = ControlValues.windows(try fields.text("hours") ?? ""), !(days.isEmpty && hours.isEmpty) else {
                throw RulePaste.Failure(tr("“days” must be such as mon,tue and “hours” such as 18:00-06:00"))
            }
            if let known = schedules.first(where: { $0.weekdays == days && $0.windows == hours }) {
                draft.scheduleID = known.id
            } else {
                guard let newSchedule else { throw RulePaste.Failure(tr("there is no schedule for these days and hours")) }
                draft.scheduleID = newSchedule(days, hours).id
            }
        }
        let during: [String: RuleAction] = ["allow": .allow, "deny": .deny, "ask": .ask]
        if let scheduled = try fields.choice("duringSchedule", during) {
            guard draft.scheduleID != nil, action != .pass else {
                throw RulePaste.Failure(tr("“duringSchedule” needs a “schedule” and an action other than continue"))
            }
            draft.scheduledAction = scheduled
        }
        if try fields.flag("blockUnlessAllowed") == true {
            guard action == .ask || draft.scheduledAction == .ask else {
                throw RulePaste.Failure(tr("“blockUnlessAllowed” is only for a rule that asks"))
            }
            draft.blocksUnlessAllowed = true
        }
        draft.isEnabled = try fields.flag("enabled") ?? true
        draft.isPriority = try fields.flag("priority") ?? false
        if draft.isPriority && isTopToBottom {
            throw RulePaste.Failure(tr("“priority” does not apply while rules are read top to bottom"))
        }
    }


    private func readApplication(_ fields: Fields, into draft: inout RuleDraft) throws {
        try fields.atMostOne(["app", "appGroup", "tag", "appleServices", "developer"])
        if let ref = try program("app", fields) {
            draft.appKind = .app
            draft.appRef = ref
            draft.identifyBy = ref.identifyBy
        }
        if let name = try fields.text("appGroup") {
            draft.appKind = .group
            draft.appGroupID = try find(name, in: appGroups, .appGroup, \.name).id
        }
        if let written = try fields.text("tag") {
            let tag = try Self.tag(written, among: appGroups)
            draft.appKind = .tag
            draft.appTag = tag
        }
        if let apple = try fields.flag("appleServices") {
            guard apple else { throw RulePaste.Failure(tr("“appleServices” can only be true")) }
            draft.appKind = .appleServices
        }
        if let team = try fields.text("developer") {
            guard DeveloperRef.isTeamID(team) else { throw RulePaste.Failure(tr("“developer” must be a team identifier, ten letters and digits")) }
            draft.appKind = .developer
            draft.developer = DeveloperRef(teamID: team, name: team)
        }

        for key in ["identifyBy", "anyVersion", "allowUpdates", "script"] where fields.has(key) && draft.appKind != .app {
            throw RulePaste.Failure(tr("“\(key)” needs “app”"))
        }
        if let identify = try fields.choice("identifyBy", ["signature": IdentifyBy.signature, "path": .path]) {
            if identify == .signature && draft.appRef?.bundleID == nil {
                throw RulePaste.Failure(tr("this program has no bundle identifier, so it is identified by path"))
            }
            draft.identifyBy = identify
        }
        let byPath = draft.appRef?.bundleID == nil || draft.identifyBy == .path
        if try fields.flag("anyVersion") == true {
            guard byPath, let path = draft.appRef?.path, VersionedPath.pattern(for: path) != nil else {
                throw RulePaste.Failure(tr("“anyVersion” needs a program identified by a path with a version in it"))
            }
            draft.anyVersion = true
        }
        if try fields.flag("allowUpdates") == true {
            guard byPath, !draft.anyVersion else {
                throw RulePaste.Failure(tr("“allowUpdates” needs a program identified by one path"))
            }
            draft.allowUpdatesAtPath = true
        }
        if try fields.flag("includeHelpers") == true {
            guard draft.appKind == .app || draft.appKind == .group || draft.appKind == .tag else {
                throw RulePaste.Failure(tr("“includeHelpers” needs “app”, “appGroup” or “tag”"))
            }
            draft.coversHelpers = true
        }
        if try fields.flag("verifiedDevelopersOnly") == true {
            guard draft.appKind == .any || draft.appKind == .group else {
                throw RulePaste.Failure(tr("“verifiedDevelopersOnly” is for any application or an application group"))
            }
            draft.verifiedOnly = true
        }
        if let value = fields.object["runBy"] {
            switch value as? String {
            case "me": draft.owner = .user(userID)
            case "system": draft.owner = .system
            default:
                guard let id = Fields.number(value).flatMap({ UInt32($0) }) else {
                    throw RulePaste.Failure(tr("“runBy” must be me, system or a user id"))
                }
                draft.owner = .user(id)
            }
        }
        if let path = try fields.text("script") {
            guard draft.appRef?.path.map(InterpreterScript.isInterpreter) == true else {
                throw RulePaste.Failure(tr("“script” needs an interpreter as “app”"))
            }
            guard let found = script(path) else { throw RulePaste.Failure(tr("no script at “\(path)”")) }
            draft.script = found
        }
        if let starter = try program("startedBy", fields) { draft.chooseStarter(starter) }
        if try fields.flag("throughOthers") == true {
            guard draft.viaRef != nil else { throw RulePaste.Failure(tr("“throughOthers” needs “startedBy”")) }
            draft.viaAnyDepth = true
        }
    }


    private func readConnection(_ fields: Fields, into draft: inout RuleDraft) throws {
        let directions: [String: DirectionMatcher] = ["outgoing": .outgoing, "incoming": .incoming, "both": .both]
        if let direction = try fields.choice("direction", directions) { draft.direction = direction }

        try fields.atMostOne(["domain", "host", "address", "regex", "network", "hostGroup"])
        let written: [(String, RuleDraft.ServerKind)] = [("domain", .domain), ("host", .host), ("address", .address), ("regex", .regex)]
        for (key, kind) in written {
            if let value = try fields.text(key) {
                draft.serverKind = kind
                draft.serverText = value
            }
        }
        let scopes = Dictionary(uniqueKeysWithValues: NetworkScope.allCases.map { ($0.rawValue, $0) })
        if let scope = try fields.choice("network", scopes) {
            draft.serverKind = .network
            draft.networkScope = scope
        }
        if let name = try fields.text("hostGroup") {
            draft.serverKind = .group
            draft.hostGroupID = try find(name, in: hostGroups, .hostGroup, \.name).id
        }

        try fields.atMostOne(["port", "portGroup"])
        if let value = fields.object["port"] {
            guard let text = value as? String ?? Fields.number(value) else {
                throw RulePaste.Failure(tr("“port” must be a number or a range"))
            }
            let ends = text.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
            guard ends.count <= 2 else { throw RulePaste.Failure(tr("“\(text)” is not a port or a port range")) }
            draft.portKind = ends.count == 2 ? .range : .single
            draft.portText = ends[0]
            draft.portEndText = ends.count == 2 ? ends[1] : ""
        }
        if let name = try fields.text("portGroup") {
            draft.portKind = .group
            draft.portGroupID = try find(name, in: portGroups, .portGroup, \.name).id
        }
        let transports = Dictionary(uniqueKeysWithValues: TransportMatcher.allCases.map { ($0.rawValue, $0) })
        if let transport = try fields.choice("protocol", transports) { draft.transport = transport }

        if let policy = try fields.choice("vpn", ["required": VPNPolicy.required, "exempt": .exempt]) {
            if policy == .exempt && draft.action != .allow && draft.scheduledAction != .allow {
                throw RulePaste.Failure(tr("only an Allow rule can be exempt from the VPN"))
            }
            draft.vpn = policy
        }

        try fields.atMostOne(["interface", "interfaceName"])
        let kinds: [String: NetworkInterface.Kind] = ["wifi": .wifi, "ethernet": .ethernet, "vpn": .vpn,
                                                      "loopback": .loopback, "other": .other]
        if let kind = try fields.choice("interface", kinds) {
            draft.interfaceKind = .kind
            draft.interfaceType = kind
        }
        if let name = try fields.text("interfaceName") {
            draft.interfaceKind = .named
            draft.interfaceName = name
        }

        try fields.atMostOne(["countries", "exceptCountries"])
        for (key, kind) in [("countries", RuleDraft.GeoKind.countries), ("exceptCountries", .except)] where fields.has(key) {
            guard let list = fields.object[key] as? [String], !list.isEmpty else {
                throw RulePaste.Failure(tr("“\(key)” must be a list of country codes"))
            }
            let codes = list.map { $0.uppercased() }
            let known = Set(CountryCatalog.all.map(\.code))
            if let wrong = codes.first(where: { !known.contains($0) }) {
                throw RulePaste.Failure(tr("“\(wrong)” is not a country code"))
            }
            draft.geoKind = kind
            draft.geoCodes = Set(codes).sorted()
        }
    }


    private func readDetails(_ fields: Fields, into draft: inout RuleDraft) throws {
        if let name = try fields.text("group") { draft.groupID = try find(name, in: groups, .ruleGroup, \.name).id }
        if try fields.flag("onlyThisMac") == true { draft.machineID = thisMac }
        draft.name = try fields.text("name") ?? ""
        draft.notes = try fields.text("notes") ?? ""
        draft.extras.alert = try fields.flag("notify") ?? false
        draft.extras.capture = try fields.flag("capture") ?? false
        if let name = try fields.text("sound") { draft.extras.sound = try find(name, in: SystemSounds.names, .sound, \.self) }
        if let name = try fields.text("addServerTo") {
            draft.extras.hostGroupID = try find(name, in: hostGroups.filter { $0.kind == .group }, .hostGroup, \.name).id
        }
        if let name = try fields.text("addApplicationTo") {
            draft.extras.appGroupID = try find(name, in: appGroups, .appGroup, \.name).id
        }
    }


    private func program(_ key: String, _ fields: Fields) throws -> AppRef? {
        guard let written = try fields.text(key) else { return nil }
        guard let found = application(written) else { throw RulePaste.Failure(tr("no application found for “\(written)”")) }
        return found
    }

    private enum Listed {
        case schedule, appGroup, hostGroup, portGroup, ruleGroup, sound

        func missing(_ name: String) -> String {
            switch self {
            case .schedule: tr("there is no schedule “\(name)”")
            case .appGroup: tr("there is no application group “\(name)”")
            case .hostGroup: tr("there is no host group “\(name)”")
            case .portGroup: tr("there is no port group “\(name)”")
            case .ruleGroup: tr("there is no rule group “\(name)”")
            case .sound: tr("there is no sound “\(name)”")
            }
        }

        func repeated(_ name: String) -> String {
            switch self {
            case .schedule: tr("more than one schedule is called “\(name)”")
            case .appGroup: tr("more than one application group is called “\(name)”")
            case .hostGroup: tr("more than one host group is called “\(name)”")
            case .portGroup: tr("more than one port group is called “\(name)”")
            case .ruleGroup: tr("more than one rule group is called “\(name)”")
            case .sound: tr("more than one sound is called “\(name)”")
            }
        }
    }

    private func find<T>(_ name: String, in list: [T], _ kind: Listed, _ title: KeyPath<T, String>) throws -> T {
        let matches = list.filter { $0[keyPath: title] == name }
        guard let first = matches.first else { throw RulePaste.Failure(kind.missing(name)) }
        guard matches.count == 1 else { throw RulePaste.Failure(kind.repeated(name)) }
        return first
    }

    private static func tag(_ written: String, among groups: [AppGroup]) throws -> String {
        let tag = AppGroup.normalizedTag(written)
        let collapsed = written.split(whereSeparator: \.isWhitespace).joined(separator: " ")
        guard !tag.isEmpty else { throw RulePaste.Failure(tr("“tag” must not be empty")) }
        guard collapsed.count <= AppGroup.maxTagLength else {
            throw RulePaste.Failure(tr("“tag” is longer than \(AppGroup.maxTagLength) characters"))
        }
        guard groups.contains(where: { $0.tags.contains(tag) }) else {
            throw RulePaste.Failure(tr("no application group carries the tag “\(tag)”"))
        }
        return tag
    }

    private static func date(_ written: String) -> Date? {
        if let date = ISO8601DateFormatter().date(from: written) { return date }
        let local = DateFormatter()
        local.locale = Locale(identifier: "en_US_POSIX")
        local.dateFormat = "yyyy-MM-dd HH:mm"
        return local.date(from: written)
    }

    private struct Fields {
        let object: [String: Any]

        func has(_ key: String) -> Bool { object[key] != nil }

        func text(_ key: String) throws -> String? {
            guard let value = object[key] else { return nil }
            guard let string = value as? String else { throw RulePaste.Failure(tr("“\(key)” must be text")) }
            return string
        }

        func flag(_ key: String) throws -> Bool? {
            guard let value = object[key] else { return nil }
            guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else {
                throw RulePaste.Failure(tr("“\(key)” must be true or false"))
            }
            return number.boolValue
        }

        func choice<T>(_ key: String, _ values: [String: T]) throws -> T? {
            guard let written = try text(key) else { return nil }
            guard let value = values[written] else {
                throw RulePaste.Failure(tr("“\(key)” must be one of: \(values.keys.sorted().joined(separator: ", "))"))
            }
            return value
        }

        func atMostOne(_ keys: [String]) throws {
            let given = keys.filter(has)
            guard given.count <= 1 else {
                throw RulePaste.Failure(tr("give only one of \(given.map { tr("“\($0)”") }.joined(separator: ", "))"))
            }
        }

        static func number(_ value: Any) -> String? {
            guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
            return number.stringValue
        }
    }
}

extension AppModel {
    func shortRuleContext(application: @escaping (String) -> AppRef?) -> ShortRuleContext {
        ShortRuleContext(application: application, appGroups: appGroups, hostGroups: hostGroups, portGroups: portGroups,
                         schedules: schedules, groups: groups, thisMac: settings.ruleSyncID,
                         isTopToBottom: isTopToBottom, now: clock())
    }

    func pasteDetails(of rule: Rule, new: [Schedule] = []) -> [String] {
        var out: [String] = []
        if !rule.name.isEmpty { out.append(tr("Name: \(rule.name)")) }
        if let shown = group(id: rule.groupID) { out.append(tr("Group: \(shown.title)")) }
        if case .app(let ref) = rule.condition.app {
            out.append(ref.identifyBy == .signature ? tr("Identified by signature")
                       : ref.pinnedHash == nil ? tr("Identified by path") : tr("Identified by path, this version only"))
        }
        if case .group(let id) = rule.condition.server, let found = hostGroups.first(where: { $0.id == id }) {
            out.append(tr("Host group: \(found.name)"))
        }
        if case .group(let id) = rule.condition.port, let found = portGroups.first(where: { $0.id == id }) {
            out.append(tr("Port group: \(found.name)"))
        }
        if let id = rule.scheduleID {
            let schedule = (new + schedules).first { $0.id == id }
            let name = schedule?.name ?? scheduleName(id), times = schedule?.summary() ?? name
            let named = times == name ? name : "\(name), \(times)"
            out.append(rule.scheduledAction.map { tr("Schedule: \(named), \($0.title) during it") } ?? tr("Schedule: \(named), applies only then"))
        }
        if rule.blocksUnlessAllowed == true { out.append(tr("Block unless I allow")) }
        if rule.extras?.alert == true { out.append(tr("Show notification")) }
        if rule.extras?.capture == true { out.append(tr("Save packet capture")) }
        if let sound = rule.extras?.sound { out.append(tr("Play \(sound)")) }
        if let id = rule.extras?.hostGroupID, let found = hostGroups.first(where: { $0.id == id }) {
            out.append(tr("Add server to \(found.name)"))
        }
        if let id = rule.extras?.appGroupID, let found = appGroups.first(where: { $0.id == id }) {
            out.append(tr("Add application to \(found.name)"))
        }
        if rule.machineID != nil { out.append(tr("Only on this Mac")) }
        return out
    }
}
