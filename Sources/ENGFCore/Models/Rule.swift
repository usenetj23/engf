import Foundation

public enum RuleAction: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case allow, deny, ask
    case pass

    private static let byStrictness: [RuleAction] = [.allow, .ask, .deny]

    public var id: String { rawValue }
    public var title: String { shown(storedTitle) }
    public var storedTitle: String { Self.titles[self] ?? rawValue }
    private static let titles: [RuleAction: String] = [
        .allow: stored("Allow"), .deny: stored("Deny"), .ask: stored("Ask"), .pass: stored("Continue"),
    ]
    public var strictness: Int { Self.byStrictness.firstIndex(of: self) ?? -1 }
}

public struct RuleExtras: Sendable, Codable, Hashable {
    public var hostGroupID: UUID?
    public var appGroupID: UUID?
    public var capture: Bool
    public var alert: Bool
    public var sound: String?

    public init(hostGroupID: UUID? = nil, appGroupID: UUID? = nil, capture: Bool = false, alert: Bool = false, sound: String? = nil) {
        self.hostGroupID = hostGroupID; self.appGroupID = appGroupID; self.capture = capture; self.alert = alert; self.sound = sound
    }

    public var isEmpty: Bool { self == RuleExtras() }
}


public enum RuleLifetime: Sendable, Hashable, Codable, KindCoded {
    case forever
    case untilQuit
    case untilRestart
    case untilLogout
    case until(Date)

    private static let named: [String: RuleLifetime] = [
        "forever": .forever, "untilQuit": .untilQuit, "untilRestart": .untilRestart, "untilLogout": .untilLogout,
    ]

    public var endsWithSession: Bool { self == .untilQuit || self == .untilRestart || self == .untilLogout }

    public func isExpired(at now: Date) -> Bool {
        guard case .until(let end) = self else { return false }
        return end <= now
    }

    public func timeLeft(at now: Date) -> String? {
        guard case .until(let end) = self, end > now else { return nil }
        let minutes = Int((end.timeIntervalSince(now) / 60).rounded(.up))
        if minutes < 60 { return tr("\(minutes) min left") }
        let hours = (minutes + 59) / 60
        if hours < 48 { return tr("\(hours) h left") }
        return tr("\((hours + 23) / 24) days left")
    }

    public var title: String {
        switch self {
        case .until(let end): tr("Until \(end.formatted(date: .abbreviated, time: .shortened))")
        case .forever: tr("Forever")
        case .untilLogout: tr("Until Logout")
        case .untilRestart: tr("Until Restart")
        case .untilQuit: tr("Until Quit")
        }
    }

    var wire: (kind: String, field: String, value: (any Encodable)?) {
        if case .until(let end) = self { return ("until", "date", end) }
        return (Self.named.first { $0.value == self }?.key ?? "forever", "date", nil)
    }

    public init(from decoder: Decoder) throws {
        let (kind, c) = try decoder.kindContainer()
        if kind == "until" {
            self = .until(try c.field("date"))
        } else if let lifetime = Self.named[kind] {
            self = lifetime
        } else {
            throw c.unknownKind(kind, of: "lifetime")
        }
    }
}


public enum GroupColor: String, Sendable, Codable, CaseIterable, Hashable {
    case blue, purple, orange, gray, green, red, teal, pink, indigo, yellow
    case mint, cyan, brown, coral, lime, navy, maroon, lavender, olive, sand

    public init(from decoder: Decoder) throws {
        self = Self(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .gray
    }
}

public struct RuleGroup: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var color: GroupColor
    public var isEnabled: Bool
    public var sortOrder: Int
    public var machineID: String?
    public var keepsAtBottom: Bool?

    public init(id: UUID = UUID(), name: String, color: GroupColor = .blue, isEnabled: Bool = true, sortOrder: Int = 0,
                machineID: String? = nil) {
        (self.id, self.name, self.color) = (id, name, color)
        (self.isEnabled, self.sortOrder, self.machineID) = (isEnabled, sortOrder, machineID)
    }
}

public struct Rule: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var notes: String
    public var action: RuleAction
    public var condition: RuleCondition
    public var isEnabled: Bool
    public var createdAt: Date
    public var modifiedAt: Date?
    public var lastMatchedAt: Date?
    public var matchCount: Int
    public var lifetime: RuleLifetime
    public var groupID: UUID
    public var sortOrder: Int
    public var exceptionForBlocklistID: UUID?
    public var isPriority: Bool
    public var isUnapproved: Bool
    public var isAutomaticBlock: Bool?
    public var extras: RuleExtras?
    public var scheduleID: UUID?
    public var scheduledAction: RuleAction?
    public var blocksUnlessAllowed: Bool?
    public var coversHelpers: Bool?
    public var vpn: VPNPolicy?
    public var exitCountry: ExitCountryRule?
    public var sectionScheduleID: UUID?
    public var machineID: String?
    public var routeVia: RouteTarget?
    public var routeIfUnavailable: RouteUnavailable?
    public var routeFallback: RouteFallback?
    public var serviceClass: ServiceClass?
    public var hasUnknownCondition: Bool?
    public var isManaged = false

    public init(id: UUID = UUID(), name: String = "", notes: String = "", action: RuleAction, condition: RuleCondition,
                isEnabled: Bool = true, createdAt: Date = Date(), modifiedAt: Date? = nil,
                lastMatchedAt: Date? = nil, matchCount: Int = 0, lifetime: RuleLifetime = .forever, groupID: UUID,
                sortOrder: Int = 0, exceptionForBlocklistID: UUID? = nil, isPriority: Bool = false,
                isUnapproved: Bool = false, extras: RuleExtras? = nil, scheduleID: UUID? = nil, sectionScheduleID: UUID? = nil,
                scheduledAction: RuleAction? = nil, machineID: String? = nil) {
        (self.id, self.name, self.notes, self.action, self.condition) = (id, name, notes, action, condition)
        (self.isEnabled, self.createdAt, self.modifiedAt, self.lastMatchedAt) = (isEnabled, createdAt, modifiedAt, lastMatchedAt)
        (self.matchCount, self.lifetime, self.groupID, self.sortOrder) = (matchCount, lifetime, groupID, sortOrder)
        (self.exceptionForBlocklistID, self.isPriority, self.isUnapproved) = (exceptionForBlocklistID, isPriority, isUnapproved)
        (self.extras, self.scheduleID, self.sectionScheduleID) = (extras, scheduleID, sectionScheduleID)
        (self.scheduledAction, self.machineID) = (scheduledAction, machineID)
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, notes, action, condition, isEnabled, createdAt, modifiedAt, lastMatchedAt, matchCount, lifetime, groupID, sortOrder
        case exceptionForBlocklistID, isPriority, isUnapproved, extras, scheduleID, sectionScheduleID, scheduledAction, machineID
        case blocksUnlessAllowed, coversHelpers, vpn, exitCountry, isAutomaticBlock
        case routeVia, routeIfUnavailable, serviceClass, routeFallback, hasUnknownCondition
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func required<T: Decodable>(_ key: CodingKeys) throws -> T { try c.decode(T.self, forKey: key) }
        self.init(id: try required(.id), name: try required(.name), notes: try required(.notes), action: try required(.action),
                  condition: try required(.condition), isEnabled: try required(.isEnabled), createdAt: try required(.createdAt),
                  matchCount: try required(.matchCount), lifetime: try required(.lifetime), groupID: try required(.groupID),
                  sortOrder: try required(.sortOrder))
        try c.fill(&modifiedAt, .modifiedAt)
        try c.fill(&lastMatchedAt, .lastMatchedAt)
        try c.fill(&exceptionForBlocklistID, .exceptionForBlocklistID)
        try c.fill(&isPriority, .isPriority)
        try c.fill(&isUnapproved, .isUnapproved)
        try c.fill(&extras, .extras)
        try c.fill(&scheduleID, .scheduleID)
        try c.fill(&sectionScheduleID, .sectionScheduleID)
        try c.fill(&scheduledAction, .scheduledAction)
        try c.fill(&machineID, .machineID)
        try c.fill(&blocksUnlessAllowed, .blocksUnlessAllowed)
        try c.fill(&coversHelpers, .coversHelpers)
        try c.fill(&isAutomaticBlock, .isAutomaticBlock)
        try c.fill(&vpn, .vpn)
        try c.fill(&hasUnknownCondition, .hasUnknownCondition)
        try c.fill(&routeVia, .routeVia)
        c.fillLeniently(&exitCountry, .exitCountry)
        c.fillLeniently(&routeIfUnavailable, .routeIfUnavailable)
        c.fillLeniently(&serviceClass, .serviceClass)
        c.fillLeniently(&routeFallback, .routeFallback)
    }

    public var goesFirst: Bool { isAutomaticBlock == true && action == .deny }

    public var asksForRelay: Bool {
        (action == .allow || scheduledAction == .allow) && (routeVia != nil || serviceClass != nil)
    }

    public var objectIDs: [UUID] {
        var ids: [UUID] = []
        if case .group(let id) = condition.app { ids.append(id) }
        if case .group(let id) = condition.server { ids.append(id) }
        if case .group(let id) = condition.port { ids.append(id) }
        if let id = extras?.appGroupID { ids.append(id) }
        if let id = extras?.hostGroupID { ids.append(id) }
        return ids
    }

    public func title(appGroups: [AppGroup] = []) -> String {
        let who = wordsForSubject(appGroups).map(\.shown).joined(separator: " ")
        let server = wordsForServer.map(\.shown).joined(separator: " ")
        return switch action {
        case .allow: tr("Allow \(who) → \(server)")
        case .deny: tr("Deny \(who) → \(server)")
        case .ask: tr("Ask \(who) → \(server)")
        case .pass: tr("Continue \(who) → \(server)")
        }
    }

    public func storedTitle(appGroups: [AppGroup] = []) -> String {
        let who = wordsForSubject(appGroups).map(\.text).joined(separator: " ")
        let server = wordsForServer.map(\.text).joined(separator: " ")
        return switch action {
        case .allow: RuleWords.allow(who, server)
        case .deny: RuleWords.deny(who, server)
        case .ask: RuleWords.ask(who, server)
        case .pass: RuleWords.pass(who, server)
        }
    }

    private func wordsForSubject(_ appGroups: [AppGroup]) -> [RuleWords] {
        let subject: RuleWords = switch condition.app {
        case .any: .init(RuleWords.all)
        case .app(let ref): .init(name: ref.name)
        case .appleServices: .init(AppleServices.storedTitle)
        case .tag(let tag): .init(stored("programs tagged \(tag)"))
        case .developer(let developer): .init(stored("\(developer.name) (developer)"))
        case .group(let id): .init(appGroups.first { $0.id == id }.map { stored("\($0.name) (group)") } ?? stored("app group (group)"))
        }
        let further: [String?] = [
            condition.verifiedOnly ? RuleWords.verified : nil, condition.owner?.storedPhrase,
            condition.script.map { stored("running \($0.name)##script") }, condition.via.map { stored("via \($0.name)") },
        ]
        return [subject] + further.compactMap { $0.map { RuleWords($0) } }
    }

    private var wordsForServer: [RuleWords] {
        let route: String? = routeVia.map { target in
            let name = target.storedPhrase
            return routeIfUnavailable == .block ? stored("via \(name) only") : stored("via \(name)")
        }
        let places = condition.server == .any && !condition.geo.codes.isEmpty ? condition.geo.codes.joined(separator: ", ") : nil
        let server: RuleWords = switch condition.server {
        case .host, .cidr: .init(name: condition.server.storedPhrase)
        default: .init(places.map { condition.geo.isExclusion ? stored("any server except \($0)") : stored("any server from \($0)") }
                       ?? condition.server.storedPhrase)
        }
        let further: [String?] = [
            places == nil ? condition.geo.storedPhrase : nil, exitCountry.map { exit in Localization.inEnglish { exit.phrase } }, condition.whileInterface?.storedPhrase,
            route, serviceClass.map { priority in stored("with \(Localization.inEnglish { priority.title }) priority") },
        ]
        return [server] + further.compactMap { $0.map { RuleWords($0) } }
    }

    public func displayName(appGroups: [AppGroup] = []) -> String { name.isEmpty ? title(appGroups: appGroups) : name }

    public func storedDisplayName(appGroups: [AppGroup] = []) -> String { name.isEmpty ? storedTitle(appGroups: appGroups) : name }
}

public extension Rule {
    func differsOnlyInStatistics(from other: Rule) -> Bool {
        var copy = self
        copy.matchCount = other.matchCount
        copy.lastMatchedAt = other.lastMatchedAt
        return copy == other
    }
}

private struct RuleWords {
    let text: String
    private let isName: Bool

    init(_ text: String) { self.text = text; isName = false }
    init(name: String) { text = name; isName = true }

    var shown: String { isName ? text : ENGFCore.shown(text) }

    private static let slot = StoredTemplate.slot
    static let allow = StoredTemplate(stored("Allow \(slot) → \(slot)"))
    static let deny = StoredTemplate(stored("Deny \(slot) → \(slot)"))
    static let ask = StoredTemplate(stored("Ask \(slot) → \(slot)"))
    static let pass = StoredTemplate(stored("Continue \(slot) → \(slot)"))
    static let all = stored("all"), verified = stored("(verified)")
}
