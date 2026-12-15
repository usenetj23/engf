import Foundation

public enum RuleAction: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case allow, deny, ask
    case pass
    public var id: String { rawValue }
    public var title: String { self == .pass ? "Continue" : rawValue.capitalized }
    public var strictness: Int {
        switch self { case .pass: -1; case .allow: 0; case .ask: 1; case .deny: 2 }
    }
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

    public var isEmpty: Bool { hostGroupID == nil && appGroupID == nil && !capture && !alert && sound == nil }
}


public struct DeveloperRef: Sendable, Hashable, Codable {
    public var teamID: String
    public var name: String

    public init(teamID: String, name: String) { self.teamID = teamID; self.name = name }

    public func matches(_ app: AppIdentity) -> Bool { app.signing.isVerified && app.signing.teamID == teamID }

    public static func isTeamID(_ text: String) -> Bool {
        text.count == 10 && text.allSatisfy { $0.isASCII && ($0.isUppercase || $0.isNumber) }
    }
}

public enum AppMatcher: Sendable, Hashable, Codable {
    case any
    case app(AppRef)
    case group(UUID)
    case tag(String)
    case appleServices
    case developer(DeveloperRef)

    enum CodingKeys: String, CodingKey { case kind, app, group, developer, tag }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .kind) {
        case "any": self = .any
        case "app": self = .app(try c.decode(AppRef.self, forKey: .app))
        case "group": self = .group(try c.decode(UUID.self, forKey: .group))
        case "tag": self = .tag(AppGroup.normalizedTag(try c.decode(String.self, forKey: .tag)))
        case "appleServices": self = .appleServices
        case "developer": self = .developer(try c.decode(DeveloperRef.self, forKey: .developer))
        case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown app matcher \(other)")
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .any: try c.encode("any", forKey: .kind)
        case .app(let a): try c.encode("app", forKey: .kind); try c.encode(a, forKey: .app)
        case .group(let g): try c.encode("group", forKey: .kind); try c.encode(g, forKey: .group)
        case .tag(let t): try c.encode("tag", forKey: .kind); try c.encode(t, forKey: .tag)
        case .appleServices: try c.encode("appleServices", forKey: .kind)
        case .developer(let d): try c.encode("developer", forKey: .kind); try c.encode(d, forKey: .developer)
        }
    }
}

public enum NetworkScope: String, Sendable, Hashable, Codable, CaseIterable {
    case localNetwork, multicast, broadcast, bonjour
    case onLink

    public var title: String {
        switch self {
        case .localNetwork: "Local Network"
        case .multicast: "Multicast"
        case .broadcast: "Broadcast"
        case .bonjour: "Bonjour"
        case .onLink: "This Network"
        }
    }

    public func contains(_ address: IPAddress) -> Bool {
        switch self {
        case .localNetwork: address.isLocalNetwork
        case .multicast: address.isMulticast
        case .broadcast: address.isBroadcast
        case .bonjour: address == IPAddress("224.0.0.251") || address == IPAddress("ff02::fb")
        case .onLink: address.isLocalNetwork && !address.isMulticast && !address.isBroadcast && !address.isLoopback
        }
    }
}

public enum ServerMatcher: Sendable, Hashable, Codable {
    case any
    case host(String)
    case domain(String)
    case cidr(CIDR)
    case group(UUID)
    case network(NetworkScope)
    case regex(String)
    case unsupported(kind: String, value: String?)

    enum CodingKeys: String, CodingKey { case kind, value }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        if kind == "any" { self = .any; return }
        guard let value = try c.decodeIfPresent(String.self, forKey: .value) else {
            self = .unsupported(kind: kind, value: nil); return
        }
        switch kind {
        case "host": self = .host(DomainName.normalize(value))
        case "domain": self = .domain(DomainName.normalize(value))
        case "cidr":
            guard let cidr = CIDR(value) else {
                throw DecodingError.dataCorruptedError(forKey: .value, in: c, debugDescription: "Invalid CIDR \(value)")
            }
            self = .cidr(cidr)
        case "regex": self = .regex(value)
        case "group":
            guard let id = UUID(uuidString: value) else {
                throw DecodingError.dataCorruptedError(forKey: .value, in: c, debugDescription: "Invalid host group \(value)")
            }
            self = .group(id)
        case "network":
            if let scope = NetworkScope(rawValue: value) { self = .network(scope) } else { self = .unsupported(kind: kind, value: value) }
        default: self = .unsupported(kind: kind, value: value)
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .any: try c.encode("any", forKey: .kind)
        case .host(let h): try c.encode("host", forKey: .kind); try c.encode(h, forKey: .value)
        case .domain(let d): try c.encode("domain", forKey: .kind); try c.encode(d, forKey: .value)
        case .cidr(let r): try c.encode("cidr", forKey: .kind); try c.encode(r.description, forKey: .value)
        case .group(let id): try c.encode("group", forKey: .kind); try c.encode(id.uuidString, forKey: .value)
        case .network(let scope): try c.encode("network", forKey: .kind); try c.encode(scope.rawValue, forKey: .value)
        case .regex(let pattern): try c.encode("regex", forKey: .kind); try c.encode(pattern, forKey: .value)
        case .unsupported(let kind, let value): try c.encode(kind, forKey: .kind); try c.encodeIfPresent(value, forKey: .value)
        }
    }

    public var phrase: String {
        switch self {
        case .any: "any server"
        case .host(let h): h
        case .domain(let d): "any server in \(d)"
        case .cidr(let r): r.description
        case .group: "a host group"
        case .network(let scope):
            switch scope { case .localNetwork: "the local network"; case .onLink: "this network"; default: "\(scope.title) addresses" }
        case .regex(let pattern): "servers matching \(pattern)"
        case .unsupported: "a server this version does not know"
        }
    }
    public var kindTitle: String {
        switch self {
        case .any: "Any"
        case .host: "Host"
        case .domain: "Domain"
        case .cidr(let r): r.isSingleAddress ? "IP" : "IP range"
        case .group: "Host group"
        case .network: "Network"
        case .regex: "Regex"
        case .unsupported: "Unsupported"
        }
    }
}

public enum PortMatcher: Sendable, Hashable, Codable {
    case any
    case single(UInt16)
    case range(UInt16, UInt16)
    case group(UUID)

    public func matches(_ port: UInt16) -> Bool {
        switch self {
        case .any: true
        case .single(let p): p == port
        case .range(let lo, let hi): (min(lo, hi)...max(lo, hi)).contains(port)
        case .group: false
        }
    }
    public var title: String {
        switch self { case .any: "Any"; case .single(let p): "\(p)"; case .range(let a, let b): "\(a)-\(b)"; case .group: "a port group" }
    }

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

public enum TransportMatcher: String, Sendable, Hashable, Codable, CaseIterable {
    case any, tcp, udp, icmp
    public var title: String { self == .any ? "Any" : rawValue.uppercased() }
    public func matches(_ t: TransportProtocol) -> Bool { self == .any || t.wireProtocol.rawValue == rawValue }
}

public enum DirectionMatcher: String, Sendable, Hashable, Codable, CaseIterable {
    case outgoing, incoming, both
    public var title: String { self == .both ? "Both" : rawValue.capitalized }
    public func matches(_ d: TrafficDirection) -> Bool { self == .both || d.rawValue == rawValue }
}

public enum VPNPolicy: String, Sendable, Codable, Hashable, CaseIterable {
    case required
    case exempt
}

public enum InterfaceMatcher: Sendable, Hashable, Codable {
    case any
    case kind(NetworkInterface.Kind)
    case named(String)

    public func matches(_ i: NetworkInterface) -> Bool {
        switch self { case .any: true; case .kind(let k): i.kind == k; case .named(let n): i.name == n }
    }
    public var title: String {
        switch self { case .any: "Any interface"; case .kind(let k): k.rawValue.capitalized; case .named(let n): n }
    }

    enum CodingKeys: String, CodingKey { case kind, value }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .kind) {
        case "any": self = .any
        case "kind":
            let raw = try c.decode(String.self, forKey: .value)
            guard let k = NetworkInterface.Kind(rawValue: raw) else {
                throw DecodingError.dataCorruptedError(forKey: .value, in: c, debugDescription: "Unknown interface kind")
            }
            self = .kind(k)
        case "named": self = .named(try c.decode(String.self, forKey: .value))
        case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown interface matcher \(other)")
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .any: try c.encode("any", forKey: .kind)
        case .kind(let k): try c.encode("kind", forKey: .kind); try c.encode(k.rawValue, forKey: .value)
        case .named(let n): try c.encode("named", forKey: .kind); try c.encode(n, forKey: .value)
        }
    }
}

public enum ProcessOwner: Sendable, Hashable, Codable {
    case system
    case user(UInt32)

    public static let firstPersonID: UInt32 = 500

    public func matches(_ userID: UInt32) -> Bool {
        switch self {
        case .system: userID < Self.firstPersonID
        case .user(let id): userID == id
        }
    }

    public var phrase: String {
        switch self {
        case .system: "run by the system"
        case .user(let id): id == getuid() ? "run by you" : "run by \(LocalUsers.name(for: id))"
        }
    }
}

public struct RuleCondition: Sendable, Hashable, Codable {
    public var app: AppMatcher
    public var server: ServerMatcher
    public var port: PortMatcher
    public var transport: TransportMatcher
    public var direction: DirectionMatcher
    public var interface: InterfaceMatcher
    public var geo: GeoMatcher
    public var via: AppRef?
    public var script: ScriptRef?
    public var owner: ProcessOwner?
    public var whileInterface: InterfaceActivity?
    public var verifiedOnly = false

    public init(app: AppMatcher = .any, server: ServerMatcher = .any, port: PortMatcher = .any, transport: TransportMatcher = .any,
                direction: DirectionMatcher = .outgoing, interface: InterfaceMatcher = .any, geo: GeoMatcher = .any, via: AppRef? = nil) {
        self.via = via
        self.app = app; self.server = server; self.port = port; self.transport = transport
        self.direction = direction; self.interface = interface; self.geo = geo
    }

    private enum CodingKeys: String, CodingKey {
        case app, server, port, transport, direction, interface, geo, via, owner, verifiedOnly, script, whileInterface
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(app: try c.decode(AppMatcher.self, forKey: .app),
                  server: try c.decode(ServerMatcher.self, forKey: .server),
                  port: try c.decode(PortMatcher.self, forKey: .port),
                  transport: try c.decode(TransportMatcher.self, forKey: .transport),
                  direction: try c.decodeIfPresent(DirectionMatcher.self, forKey: .direction) ?? .outgoing,
                  interface: try c.decodeIfPresent(InterfaceMatcher.self, forKey: .interface) ?? .any,
                  geo: try c.decodeIfPresent(GeoMatcher.self, forKey: .geo) ?? .any,
                  via: try c.decodeIfPresent(AppRef.self, forKey: .via))
        owner = try c.decodeIfPresent(ProcessOwner.self, forKey: .owner)
        verifiedOnly = try c.decodeIfPresent(Bool.self, forKey: .verifiedOnly) ?? false
        script = try c.decodeIfPresent(ScriptRef.self, forKey: .script)
        whileInterface = try c.decodeIfPresent(InterfaceActivity.self, forKey: .whileInterface)
    }
}

public enum GeoMatcher: Sendable, Hashable, Codable {
    case any
    case countries([String])
    case except([String])

    public var codes: [String] {
        switch self { case .any: []; case .countries(let list), .except(let list): list }
    }

    public var isExclusion: Bool { if case .except = self { true } else { false } }

    public var phrase: String? {
        switch self {
        case .any: nil
        case .countries(let codes): codes.isEmpty ? nil : "from " + codes.joined(separator: ", ")
        case .except(let codes): codes.isEmpty ? nil : "except " + codes.joined(separator: ", ")
        }
    }
}


public struct Specificity: Sendable, Hashable, Comparable {
    public var serverRank: Int
    public var serverDetail: Int
    public var portRank: Int
    public var appRank: Int
    public var extras: Int

    public static func < (l: Specificity, r: Specificity) -> Bool {
        (l.serverRank, l.serverDetail, l.portRank, l.appRank, l.extras) < (r.serverRank, r.serverDetail, r.portRank, r.appRank, r.extras)
    }
}

extension RuleCondition {
    public var specificity: Specificity {
        let serverRank: Int, detail: Int
        switch server {
        case .any: (serverRank, detail) = (0, 0)
        case .host: (serverRank, detail) = (4, 0)
        case .cidr(let c): (serverRank, detail) = c.isSingleAddress ? (4, 0) : (2, c.prefixLength)
        case .domain(let d): (serverRank, detail) = (3, DomainName.labelCount(d))
        case .group: (serverRank, detail) = (3, 0)
        case .network(let scope):
            let width = switch scope { case .localNetwork: 0; case .multicast: 4; case .broadcast: 32; case .bonjour: 127; case .onLink: 1 }
            (serverRank, detail) = (2, width)
        case .regex: (serverRank, detail) = (1, 0)
        case .unsupported: (serverRank, detail) = (0, 0)
        }
        let portRank: Int
        switch port { case .any: portRank = 0; case .range, .group: portRank = 1; case .single: portRank = 2 }
        let appRank: Int
        switch app { case .any: appRank = 0; case .group, .tag, .appleServices, .developer: appRank = 1; case .app: appRank = 2 }
        var extras = 0
        if transport != .any { extras += 1 }
        if via != nil { extras += 1 }
        if script != nil { extras += 1 }
        if owner != nil { extras += 1 }
        if verifiedOnly { extras += 1 }
        if direction != .both { extras += 1 }
        if interface != .any { extras += 1 }
        if geo != .any { extras += 1 }
        return Specificity(serverRank: serverRank, serverDetail: detail, portRank: portRank, appRank: appRank, extras: extras)
    }
}


public enum RuleLifetime: Sendable, Hashable, Codable {
    case forever
    case untilQuit
    case untilRestart
    case untilLogout
    case until(Date)

    public var endsWithSession: Bool { self == .untilQuit || self == .untilRestart || self == .untilLogout }

    public func isExpired(at now: Date) -> Bool {
        if case .until(let d) = self { return d <= now }
        return false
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
        case .forever: "Forever"
        case .untilQuit: "Until Quit"
        case .untilRestart: "Until Restart"
        case .untilLogout: "Until Logout"
        case .until(let d): "Until " + d.formatted(date: .abbreviated, time: .shortened)
        }
    }

    enum CodingKeys: String, CodingKey { case kind, date }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .kind) {
        case "forever": self = .forever
        case "untilQuit": self = .untilQuit
        case "untilRestart": self = .untilRestart
        case "untilLogout": self = .untilLogout
        case "until": self = .until(try c.decode(Date.self, forKey: .date))
        case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown lifetime \(other)")
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .forever: try c.encode("forever", forKey: .kind)
        case .untilQuit: try c.encode("untilQuit", forKey: .kind)
        case .untilRestart: try c.encode("untilRestart", forKey: .kind)
        case .untilLogout: try c.encode("untilLogout", forKey: .kind)
        case .until(let d): try c.encode("until", forKey: .kind); try c.encode(d, forKey: .date)
        }
    }
}


public enum GroupColor: String, Sendable, Codable, CaseIterable, Hashable {
    case blue, purple, orange, gray, green, red, teal, pink, indigo, yellow
    case mint, cyan, brown, coral, lime, navy, maroon, lavender, olive, sand

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = GroupColor(rawValue: raw) ?? .gray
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
        self.id = id; self.name = name; self.color = color; self.isEnabled = isEnabled; self.sortOrder = sortOrder
        self.machineID = machineID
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

    public init(id: UUID = UUID(), name: String = "", notes: String = "", action: RuleAction, condition: RuleCondition,
                isEnabled: Bool = true, createdAt: Date = Date(), modifiedAt: Date? = nil,
                lastMatchedAt: Date? = nil, matchCount: Int = 0, lifetime: RuleLifetime = .forever, groupID: UUID,
                sortOrder: Int = 0, exceptionForBlocklistID: UUID? = nil, isPriority: Bool = false,
                isUnapproved: Bool = false, extras: RuleExtras? = nil, scheduleID: UUID? = nil, sectionScheduleID: UUID? = nil,
                scheduledAction: RuleAction? = nil, machineID: String? = nil) {
        self.machineID = machineID
        self.id = id; self.name = name; self.notes = notes; self.action = action; self.condition = condition
        self.isEnabled = isEnabled; self.createdAt = createdAt; self.modifiedAt = modifiedAt
        self.lastMatchedAt = lastMatchedAt; self.matchCount = matchCount; self.lifetime = lifetime; self.groupID = groupID
        self.sortOrder = sortOrder; self.exceptionForBlocklistID = exceptionForBlocklistID; self.isPriority = isPriority
        self.isUnapproved = isUnapproved
        self.extras = extras
        self.scheduleID = scheduleID; self.sectionScheduleID = sectionScheduleID; self.scheduledAction = scheduledAction
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, notes, action, condition, isEnabled, createdAt, modifiedAt, lastMatchedAt, matchCount, lifetime, groupID, sortOrder
        case exceptionForBlocklistID, isPriority, isUnapproved, extras, scheduleID, sectionScheduleID, scheduledAction, machineID
        case blocksUnlessAllowed, coversHelpers, vpn, exitCountry
        case routeVia, routeIfUnavailable, serviceClass, routeFallback
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name),
                  notes: try c.decode(String.self, forKey: .notes), action: try c.decode(RuleAction.self, forKey: .action),
                  condition: try c.decode(RuleCondition.self, forKey: .condition), isEnabled: try c.decode(Bool.self, forKey: .isEnabled),
                  createdAt: try c.decode(Date.self, forKey: .createdAt),
                  modifiedAt: try c.decodeIfPresent(Date.self, forKey: .modifiedAt),
                  lastMatchedAt: try c.decodeIfPresent(Date.self, forKey: .lastMatchedAt),
                  matchCount: try c.decode(Int.self, forKey: .matchCount), lifetime: try c.decode(RuleLifetime.self, forKey: .lifetime),
                  groupID: try c.decode(UUID.self, forKey: .groupID), sortOrder: try c.decode(Int.self, forKey: .sortOrder),
                  exceptionForBlocklistID: try c.decodeIfPresent(UUID.self, forKey: .exceptionForBlocklistID),
                  isPriority: try c.decodeIfPresent(Bool.self, forKey: .isPriority) ?? false,
                  isUnapproved: try c.decodeIfPresent(Bool.self, forKey: .isUnapproved) ?? false,
                  extras: try c.decodeIfPresent(RuleExtras.self, forKey: .extras),
                  scheduleID: try c.decodeIfPresent(UUID.self, forKey: .scheduleID),
                  sectionScheduleID: try c.decodeIfPresent(UUID.self, forKey: .sectionScheduleID),
                  scheduledAction: try c.decodeIfPresent(RuleAction.self, forKey: .scheduledAction),
                  machineID: try c.decodeIfPresent(String.self, forKey: .machineID))
        blocksUnlessAllowed = try c.decodeIfPresent(Bool.self, forKey: .blocksUnlessAllowed)
        coversHelpers = try c.decodeIfPresent(Bool.self, forKey: .coversHelpers)
        vpn = try c.decodeIfPresent(VPNPolicy.self, forKey: .vpn)
        exitCountry = try? c.decodeIfPresent(ExitCountryRule.self, forKey: .exitCountry)
        routeVia = try c.decodeIfPresent(RouteTarget.self, forKey: .routeVia)
        routeIfUnavailable = try? c.decodeIfPresent(RouteUnavailable.self, forKey: .routeIfUnavailable)
        serviceClass = try? c.decodeIfPresent(ServiceClass.self, forKey: .serviceClass)
        routeFallback = try? c.decodeIfPresent(RouteFallback.self, forKey: .routeFallback)
    }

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

    public func title(appGroups: [AppGroup] = []) -> String {
        let who: String
        switch condition.app {
        case .any: who = "all"
        case .app(let a): who = a.name
        case .group(let id): who = (appGroups.first { $0.id == id }?.name ?? "app group") + " (group)"
        case .tag(let tag): who = "programs tagged \(tag)"
        case .appleServices: who = AppleServices.title
        case .developer(let d): who = d.name + " (developer)"
        }
        return "\(action.title) \(who)" + (condition.verifiedOnly ? " (verified)" : "")
            + (condition.owner.map { " \($0.phrase)" } ?? "") + (condition.script.map { " running \($0.name)" } ?? "") + (condition.via.map { " via \($0.name)" } ?? "") + " → \(condition.server.phrase)"
            + (condition.geo.phrase.map { " \($0)" } ?? "") + (exitCountry.map { " \($0.phrase)" } ?? "") + (condition.whileInterface.map { " \($0.phrase)" } ?? "") + routingPhrase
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
