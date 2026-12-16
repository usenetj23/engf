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
        self.action = action; self.source = source; self.reason = reason; self.wouldHave = wouldHave
    }

    public static func unansweredReason(allowed: Bool) -> String {
        "\(allowed ? "Allowed" : "Denied") because the alert was not answered in time"
    }
    public var wasUnanswered: Bool {
        source == .oneTimeDecision && reason == Self.unansweredReason(allowed: action == .allow)
    }

    public var matchedRuleID: UUID? { if case .rule(let id) = source { id } else { nil } }
    public var matchedBlocklistID: UUID? { if case .blocklist(let id, _) = source { id } else { nil } }
    public var isExplicit: Bool { matchedRuleID != nil || matchedBlocklistID != nil }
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

    public init(app: AppIdentity, host: String?, ip: String?, port: UInt16, transport: TransportProtocol = .tcp,
                direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi, onLocalSubnet: Bool = false,
                localPort: UInt16? = nil, onLinkSubnet: Bool = false, onSubnetBroadcast: Bool = false) {
        self.onSubnetBroadcast = onSubnetBroadcast
        self.app = app; self.host = host.map(DomainName.normalize); self.ip = ip; self.port = port
        self.transport = transport; self.direction = direction; self.interface = interface; self.onLocalSubnet = onLocalSubnet
        self.onLinkSubnet = onLinkSubnet
        self.localPort = localPort
    }

    public var servicePort: UInt16 { direction == .incoming ? localPort ?? 0 : port }

    public var isFromLocalNetwork: Bool {
        onLocalSubnet || (ip.flatMap(IPAddress.init)?.isLocalNetwork ?? false)
    }

    public var isOnLink: Bool {
        guard let address = ip.flatMap(IPAddress.init), !address.isMulticast, !address.isBroadcast, !address.isLoopback,
              !onSubnetBroadcast else { return false }
        if onLinkSubnet { return true }
        return address.isLinkLocal && interface.name.hasPrefix("en") && (interface.kind == .wifi || interface.kind == .ethernet)
    }

    public init(app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi) {
        self.init(app: app, host: endpoint.host, ip: endpoint.ip, port: endpoint.port, transport: endpoint.transport,
                  direction: direction, interface: interface, onLocalSubnet: endpoint.onLocalSubnet ?? false, localPort: endpoint.localPort,
                  onLinkSubnet: endpoint.onLink ?? false, onSubnetBroadcast: endpoint.onBroadcast ?? false)
    }
}
