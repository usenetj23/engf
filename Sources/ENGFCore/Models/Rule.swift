import Foundation

public enum RuleAction: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case allow, deny, ask
    case pass

    private static let byStrictness: [RuleAction] = [.allow, .ask, .deny]

    public var id: String { rawValue }
    public var title: String { self == .pass ? "Continue" : rawValue.capitalized }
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

    public func isOver(atLaunch now: Date, afterRestart restarted: Bool, afterLogout loggedOut: Bool) -> Bool {
        switch self {
        case .untilQuit: true
        case .untilRestart: restarted
        case .untilLogout: loggedOut
        case .forever, .until: isExpired(at: now)
        }
    }

    public func timeLeft(at now: Date) -> String? {
        guard case .until(let end) = self, end > now else { return nil }
        let minutes = Int((end.timeIntervalSince(now) / 60).rounded(.up))
        if minutes < 60 { return "\(minutes) min left" }
        let hours = (minutes + 59) / 60
        if hours < 48 { return "\(hours) h left" }
        return "\((hours + 23) / 24) days left"
    }

    public var title: String {
        switch self {
        case .until(let end): "Until " + end.formatted(date: .abbreviated, time: .shortened)
        case .forever: "Forever"
        case .untilLogout: "Until Logout"
        case .untilRestart: "Until Restart"
        case .untilQuit: "Until Quit"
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
        case routeVia, routeIfUnavailable, serviceClass, routeFallback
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

    var routingPhrase: String {
        var phrase = ""
        if let routeVia { phrase += " via \(routeVia.phrase)" + (routeIfUnavailable == .block ? " only" : "") }
        if let serviceClass { phrase += " with \(serviceClass.title) priority" }
        return phrase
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

    private func subject(_ appGroups: [AppGroup]) -> String {
        switch condition.app {
        case .any: "all"
        case .app(let ref): ref.name
        case .appleServices: AppleServices.title
        case .tag(let tag): "programs tagged \(tag)"
        case .developer(let developer): developer.name + " (developer)"
        case .group(let id): (appGroups.first { $0.id == id }?.name ?? "app group") + " (group)"
        }
    }

    public func title(appGroups: [AppGroup] = []) -> String {
        let words: [String?] = [
            action.title, subject(appGroups), condition.verifiedOnly ? "(verified)" : nil, condition.owner?.phrase,
            condition.script.map { "running \($0.name)" }, condition.via.map { "via \($0.name)" }, "→", condition.server.phrase,
            condition.geo.phrase, exitCountry?.phrase, condition.whileInterface?.phrase,
        ]
        return words.compactMap { $0 }.joined(separator: " ") + routingPhrase
    }

    public func displayName(appGroups: [AppGroup] = []) -> String { name.isEmpty ? title(appGroups: appGroups) : name }
}

public extension Rule {
    func differsOnlyInStatistics(from other: Rule) -> Bool {
        var copy = self
        copy.matchCount = other.matchCount
        copy.lastMatchedAt = other.lastMatchedAt
        return copy == other
    }
}
