import Foundation

public struct Verdict: Sendable, Codable, Hashable {
    public enum Source: Sendable, Codable, Hashable {
        case rule(UUID)
        case blocklist(id: UUID, entry: String)
        case modeDefault(OperatingMode)
        case incomingDefault
        case oneTimeDecision
        case filterDisabled
        case systemEssential
        case localNetworkIncoming
        case paused
        case lockdown
        case vpnKillSwitch
        case callMode
        case dataLimit
        case intrusionPrevention(sid: Int)
        case protocolMismatch
        case bytePattern
        case weakTls
    }

    public var action: RuleAction
    public var source: Source
    public var reason: String
    public var wouldHave: RuleAction?

    public init(action: RuleAction, source: Source, reason: String, wouldHave: RuleAction? = nil) {
        (self.action, self.source, self.reason, self.wouldHave) = (action, source, reason, wouldHave)
    }

    public static func unansweredReason(allowed: Bool) -> String {
        allowed ? unansweredAllowed : unansweredDenied
    }
    public static var quitReason: String { VerdictReason.quitAllowed }
    private static let unansweredAllowed = stored("Allowed because the alert was not answered in time")
    private static let unansweredDenied = stored("Denied because the alert was not answered in time")

    public static func unnamedServer(asked: Verdict) -> Verdict? {
        guard asked.action == .ask, case .modeDefault(.alert) = asked.source else { return nil }
        return Verdict(action: .deny, source: asked.source, reason: unnamedDenied)
    }
    private static let unnamedDenied = stored("No rule matched: blocked because macOS names neither its address nor its server")

    public static func shownReason(_ reason: String) -> String {
        let whole = shown(reason)
        guard whole == reason else { return whole }
        var rest = reason[...]
        while let colon = rest.range(of: ": ") {
            rest = rest[colon.upperBound...]
            let sentence = shown(String(rest))
            if sentence != rest { return reason[..<rest.startIndex] + sentence }
        }
        return reason
    }

    public var wasUnanswered: Bool {
        source == .oneTimeDecision && reason == Self.unansweredReason(allowed: action == .allow)
    }

    public var matchedRuleID: UUID? {
        guard case .rule(let id) = source else { return nil }
        return id
    }

    public var matchedBlocklistID: UUID? {
        guard case .blocklist(let id, _) = source else { return nil }
        return id
    }

    public var isExplicit: Bool {
        switch source { case .rule, .blocklist: true; default: false }
    }
}

public struct ConnectionRequest: Sendable, Hashable {
    public var app: AppIdentity
    public var host: String?
    public var ip: String?
    public var port: UInt16
    public var transport: TransportProtocol
    public var direction: TrafficDirection
    public var interface: NetworkInterface
    public var onLocalSubnet: Bool
    public var onLinkSubnet: Bool
    public var localPort: UInt16?
    public var onSubnetBroadcast: Bool
    public var aliases: [String: [String]] = [:]
    public var isRelayed = false

    public init(app: AppIdentity, host: String?, ip: String?, port: UInt16, transport: TransportProtocol = .tcp,
                direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi, onLocalSubnet: Bool = false,
                localPort: UInt16? = nil, onLinkSubnet: Bool = false, onSubnetBroadcast: Bool = false) {
        (self.app, self.host, self.ip, self.port) = (app, host.map(DomainName.normalize), ip, port)
        (self.transport, self.direction, self.interface, self.localPort) = (transport, direction, interface, localPort)
        (self.onLocalSubnet, self.onLinkSubnet, self.onSubnetBroadcast) = (onLocalSubnet, onLinkSubnet, onSubnetBroadcast)
    }

    public var servicePort: UInt16 { direction == .incoming ? localPort ?? 0 : port }

    public var isFromLocalNetwork: Bool {
        if onLocalSubnet { return true }
        return ip.flatMap(IPAddress.init)?.isLocalNetwork == true
    }

    public var isOnLink: Bool {
        guard let address = ip.flatMap(IPAddress.init), !address.isMulticast, !address.isBroadcast, !address.isLoopback,
              !onSubnetBroadcast else { return false }
        if onLinkSubnet { return true }
        return address.isLinkLocal && interface.name.hasPrefix("en") && (interface.kind == .wifi || interface.kind == .ethernet)
    }

    public init(app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi) {
        self.init(app: app, host: endpoint.host, ip: endpoint.ip, port: endpoint.port, transport: endpoint.transport,
                  direction: direction, interface: interface)
        localPort = endpoint.localPort
        onLocalSubnet = endpoint.onLocalSubnet == true
        onLinkSubnet = endpoint.onLink == true
        onSubnetBroadcast = endpoint.onBroadcast == true
    }

    public init(_ connection: Connection) {
        self.init(app: connection.app, endpoint: connection.endpoint, direction: connection.direction, interface: connection.interface)
        if connection.verdict.matchedBlocklistID != nil { aliases = VerdictReason.aliases(in: connection.verdict.reason) }
    }
}
