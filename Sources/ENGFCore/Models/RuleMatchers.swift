import Foundation

public enum AppMatcher: Sendable, Hashable, Codable, KindCoded {
    case any
    case app(AppRef)
    case group(UUID)
    case tag(String)
    case appleServices
    case developer(DeveloperRef)

    var wire: (kind: String, field: String, value: (any Encodable)?) {
        switch self {
        case .any: ("any", "", nil)
        case .app(let ref): ("app", "app", ref)
        case .group(let id): ("group", "group", id)
        case .tag(let tag): ("tag", "tag", tag)
        case .appleServices: ("appleServices", "", nil)
        case .developer(let developer): ("developer", "developer", developer)
        }
    }

    public init(from decoder: Decoder) throws {
        let (kind, c) = try decoder.kindContainer()
        switch kind {
        case "any": self = .any
        case "appleServices": self = .appleServices
        case "app": self = .app(try c.field("app"))
        case "group": self = .group(try c.field("group"))
        case "tag": self = .tag(AppGroup.normalizedTag(try c.field("tag")))
        case "developer": self = .developer(try c.field("developer"))
        default: throw c.unknownKind(kind, of: "app matcher")
        }
    }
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


public enum NetworkScope: String, Sendable, Hashable, Codable, CaseIterable {
    case localNetwork, multicast, broadcast, bonjour
    case onLink

    public var title: String {
        switch self {
        case .localNetwork: tr("Local Network")
        case .multicast: tr("Multicast")
        case .broadcast: tr("Broadcast")
        case .bonjour: "Bonjour"
        case .onLink: tr("This Network")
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

public enum ServerMatcher: Sendable, Hashable, Codable, KindCoded {
    case any
    case host(String)
    case domain(String)
    case cidr(CIDR)
    case group(UUID)
    case network(NetworkScope)
    case regex(String)
    case unsupported(kind: String, value: String?)

    var wire: (kind: String, field: String, value: (any Encodable)?) {
        switch self {
        case .any: ("any", "value", nil)
        case .host(let name): ("host", "value", name)
        case .domain(let name): ("domain", "value", name)
        case .cidr(let range): ("cidr", "value", range.description)
        case .group(let id): ("group", "value", id.uuidString)
        case .network(let scope): ("network", "value", scope.rawValue)
        case .regex(let pattern): ("regex", "value", pattern)
        case .unsupported(let kind, let value): (kind, "value", value)
        }
    }

    public init(from decoder: Decoder) throws {
        let (kind, c) = try decoder.kindContainer()
        if kind == "any" { self = .any; return }
        guard let text = try c.decodeIfPresent(String.self, forKey: KindKey(stringValue: "value")) else {
            self = .unsupported(kind: kind, value: nil)
            return
        }
        switch kind {
        case "host": self = .host(DomainName.normalize(text))
        case "domain": self = .domain(DomainName.normalize(text))
        case "regex": self = .regex(text)
        case "cidr":
            guard let range = CIDR(text) else { throw c.invalid("CIDR \(text)") }
            self = .cidr(range)
        case "group":
            guard let id = UUID(uuidString: text) else { throw c.invalid("host group \(text)") }
            self = .group(id)
        default:
            self = kind == "network" ? NetworkScope(rawValue: text).map(Self.network) ?? .unsupported(kind: kind, value: text)
                : .unsupported(kind: kind, value: text)
        }
    }

    public var phrase: String {
        switch self {
        case .host, .cidr: storedPhrase
        default: shown(storedPhrase)
        }
    }

    var storedPhrase: String {
        switch self {
        case .any: Self.anyServer
        case .host(let name): name
        case .domain(let name): Self.inDomain(name)
        case .cidr(let range): range.description
        case .group: Self.hostGroup
        case .network(let scope):
            switch scope {
            case .localNetwork: Self.localNetwork
            case .onLink: Self.thisNetwork
            case .multicast: Self.multicast
            case .broadcast: Self.broadcast
            case .bonjour: Self.bonjour
            }
        case .regex(let pattern): Self.matching(pattern)
        case .unsupported: Self.unknownServer
        }
    }

    private static let anyServer = stored("any server"), hostGroup = stored("a host group")
    private static let localNetwork = stored("the local network"), thisNetwork = stored("this network")
    private static let multicast = stored("Multicast addresses"), broadcast = stored("Broadcast addresses")
    private static let bonjour = stored("Bonjour addresses"), unknownServer = stored("a server this version does not know")
    private static let inDomain = StoredTemplate(stored("any server in \(StoredTemplate.slot)"))
    private static let matching = StoredTemplate(stored("servers matching \(StoredTemplate.slot)"))

    public var kindTitle: String {
        switch self {
        case .any: tr("Any")
        case .host: tr("Host")
        case .domain: tr("Domain")
        case .cidr(let range): range.isSingleAddress ? "IP" : tr("IP range")
        case .group: tr("Host group")
        case .network: tr("Network")
        case .regex: tr("Regex")
        case .unsupported: tr("Unsupported")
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
        case .single(let only): port == only
        case .range(let a, let b): (min(a, b)...max(a, b)).contains(port)
        case .group: false
        }
    }

    public var title: String {
        switch self { case .any: tr("Any"); case .single(let p): "\(p)"; case .range(let a, let b): "\(a)-\(b)"; case .group: tr("a port group") }
    }
}

public enum TransportMatcher: String, Sendable, Hashable, Codable, CaseIterable {
    case any, tcp, udp, icmp

    public var title: String { self == .any ? tr("Any") : rawValue.uppercased() }
    public func matches(_ transport: TransportProtocol) -> Bool { self == .any || rawValue == transport.wireProtocol.rawValue }
}

public enum DirectionMatcher: String, Sendable, Hashable, Codable, CaseIterable {
    case outgoing, incoming, both

    public var title: String {
        switch self { case .outgoing: tr("Outgoing"); case .incoming: tr("Incoming"); case .both: tr("Both") }
    }
    public func matches(_ direction: TrafficDirection) -> Bool { self == .both || rawValue == direction.rawValue }
}

public enum VPNPolicy: String, Sendable, Codable, Hashable, CaseIterable {
    case required
    case exempt
}


public enum InterfaceMatcher: Sendable, Hashable, Codable, KindCoded {
    case any
    case kind(NetworkInterface.Kind)
    case named(String)

    public func matches(_ interface: NetworkInterface) -> Bool {
        switch self {
        case .any: true
        case .kind(let kind): interface.kind == kind
        case .named(let name): interface.name == name
        }
    }

    public var title: String {
        switch self {
        case .any: tr("Any interface")
        case .kind(.loopback): tr("Loopback")
        case .kind(.other): tr("Other")
        case .kind(let kind): kind.rawValue.capitalized
        case .named(let name): name
        }
    }

    var wire: (kind: String, field: String, value: (any Encodable)?) {
        switch self {
        case .any: ("any", "value", nil)
        case .kind(let kind): ("kind", "value", kind.rawValue)
        case .named(let name): ("named", "value", name)
        }
    }

    public init(from decoder: Decoder) throws {
        let (kind, c) = try decoder.kindContainer()
        switch kind {
        case "any": self = .any
        case "named": self = .named(try c.value())
        case "kind":
            guard let interfaceKind = NetworkInterface.Kind(rawValue: try c.value()) else { throw c.invalid("interface kind") }
            self = .kind(interfaceKind)
        default: throw c.unknownKind(kind, of: "interface matcher")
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

    public var phrase: String { shown(storedPhrase) }

    var storedPhrase: String {
        switch self {
        case .system: stored("run by the system")
        case .user(let id): id == getuid() ? stored("run by you") : stored("run by \(LocalUsers.name(for: id))")
        }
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

    public var phrase: String? { storedPhrase.map(shown) }

    var storedPhrase: String? {
        guard !codes.isEmpty else { return nil }
        let list = codes.joined(separator: ", ")
        return isExclusion ? stored("except \(list)") : stored("from \(list)")
    }
}
