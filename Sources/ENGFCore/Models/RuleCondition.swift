import Foundation

public struct RuleCondition: Sendable, Hashable, Codable {
    public var app: AppMatcher
    public var server: ServerMatcher
    public var port: PortMatcher
    public var transport: TransportMatcher
    public var direction: DirectionMatcher
    public var interface: InterfaceMatcher
    public var geo: GeoMatcher
    public var via: AppRef?
    public var viaAnyDepth: Bool?
    public var script: ScriptRef?
    public var owner: ProcessOwner?
    public var whileInterface: InterfaceActivity?
    public var verifiedOnly = false

    public init(app: AppMatcher = .any, server: ServerMatcher = .any, port: PortMatcher = .any, transport: TransportMatcher = .any,
                direction: DirectionMatcher = .outgoing, interface: InterfaceMatcher = .any, geo: GeoMatcher = .any, via: AppRef? = nil) {
        (self.app, self.server, self.port, self.transport) = (app, server, port, transport)
        (self.direction, self.interface, self.geo, self.via) = (direction, interface, geo, via)
    }

    private enum CodingKeys: String, CodingKey {
        case app, server, port, transport, direction, interface, geo, via, viaAnyDepth, owner, verifiedOnly, script, whileInterface
    }

    func isStarted(_ app: AppIdentity, action: RuleAction) -> Bool {
        guard let via else { return true }
        let isStarter = { (program: ResponsibleApp) in via.matches(program.identity) || (action != .allow && via.contains(toolIn: program.identity)) }
        if let starter = app.responsible, isStarter(starter) { return true }
        return viaAnyDepth == true && app.ancestors?.contains(where: isStarter) == true
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(app: try c.decode(AppMatcher.self, forKey: .app), server: try c.decode(ServerMatcher.self, forKey: .server),
                  port: try c.decode(PortMatcher.self, forKey: .port), transport: try c.decode(TransportMatcher.self, forKey: .transport))
        try c.fill(&direction, .direction)
        try c.fill(&interface, .interface)
        try c.fill(&geo, .geo)
        try c.fill(&via, .via)
        try c.fill(&viaAnyDepth, .viaAnyDepth)
        try c.fill(&owner, .owner)
        try c.fill(&verifiedOnly, .verifiedOnly)
        try c.fill(&script, .script)
        try c.fill(&whileInterface, .whileInterface)
    }
}


public struct Specificity: Sendable, Hashable, Comparable {
    public var serverRank: Int
    public var serverDetail: Int
    public var portRank: Int
    public var appRank: Int
    public var extras: Int

    public static func < (l: Specificity, r: Specificity) -> Bool {
        if l.serverRank != r.serverRank { return l.serverRank < r.serverRank }
        if l.serverDetail != r.serverDetail { return l.serverDetail < r.serverDetail }
        if l.portRank != r.portRank { return l.portRank < r.portRank }
        if l.appRank != r.appRank { return l.appRank < r.appRank }
        return l.extras < r.extras
    }
}

extension ServerMatcher {
    private static let scopeWidth: [NetworkScope: Int] = [.localNetwork: 0, .onLink: 1, .multicast: 4, .broadcast: 32, .bonjour: 127]

    var rankAndDetail: (Int, Int) {
        switch self {
        case .any, .unsupported: (0, 0)
        case .regex: (1, 0)
        case .cidr(let range): range.isSingleAddress ? (4, 0) : (2, range.prefixLength)
        case .network(let scope): (2, Self.scopeWidth[scope] ?? 0)
        case .domain(let name): (3, DomainName.labelCount(name))
        case .group: (3, 0)
        case .host: (4, 0)
        }
    }
}

extension RuleCondition {
    public var specificity: Specificity {
        let (serverRank, detail) = server.rankAndDetail
        let portRank = switch port { case .any: 0; case .single: 2; case .range, .group: 1 }
        let appRank = switch app { case .any: 0; case .app: 2; case .group, .tag, .appleServices, .developer: 1 }
        let narrowing = [transport != .any, direction != .both, interface != .any, geo != .any, via != nil, script != nil,
                         owner != nil, verifiedOnly]
        return Specificity(serverRank: serverRank, serverDetail: detail, portRank: portRank, appRank: appRank,
                           extras: narrowing.filter { $0 }.count)
    }
}
