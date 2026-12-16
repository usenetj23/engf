import Foundation

public enum ConnectionState: String, Sendable, Codable, Hashable {
    case established, closed, blocked, datagram
}

public struct Connection: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var app: AppIdentity
    public var endpoint: Endpoint
    public var direction: TrafficDirection
    public var interface: NetworkInterface
    public var state: ConnectionState
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public var connectionCount: Int
    public var firstSeen: Date
    public var lastSeen: Date
    public var establishedAt: Date?
    public var isLive: Bool
    public var pid: Int32?
    public var verdict: Verdict
    public var identifiedProtocol: IdentifiedProtocol?
    public var route: RouteOutcome?

    public init(id: String? = nil, app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection = .outgoing,
                interface: NetworkInterface = .wifi, state: ConnectionState = .established, bytesSent: UInt64 = 0,
                bytesReceived: UInt64 = 0, connectionCount: Int = 1, firstSeen: Date = Date(), lastSeen: Date? = nil,
                establishedAt: Date? = nil, isLive: Bool = false, pid: Int32? = nil, verdict: Verdict) {
        self.id = id ?? Connection.makeID(app: app, endpoint: endpoint, direction: direction)
        self.app = app; self.endpoint = endpoint; self.direction = direction; self.interface = interface; self.state = state
        self.bytesSent = bytesSent; self.bytesReceived = bytesReceived; self.connectionCount = connectionCount
        self.firstSeen = firstSeen; self.lastSeen = lastSeen ?? firstSeen; self.establishedAt = establishedAt
        self.isLive = isLive; self.pid = pid; self.verdict = verdict
    }

    public static func makeID(app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection) -> String {
        "\(app.id)|\(endpoint.displayHost)|\(endpoint.servicePort(direction))|\(endpoint.transport.rawValue)|\(direction.rawValue)"
    }

    public var servicePort: UInt16 { endpoint.servicePort(direction) }

    public var isDenied: Bool { verdict.action == .deny }

    public func stateDescription(now: Date = Date()) -> String {
        switch state {
        case .established:
            guard let since = establishedAt else { return "Established" }
            let age = Formatting.relativeTime(from: since, to: now, nowLabel: "")
            return age.isEmpty ? "Established just now" : "Established for \(age)"
        case .closed: return "Closed"
        case .blocked: return "Blocked before connect"
        case .datagram: return "Datagram"
        }
    }
}

public enum ConnectionEvent: Sendable {
    case opened(Connection)
    case traffic(id: String, bytesSent: UInt64, bytesReceived: UInt64, at: Date)
    case closed(id: String, at: Date)
    case appTerminated(appID: String, at: Date)
    case alertWithdrawn(id: UUID)
    case dnsCommand(DNSCommandAnswer)
    case inspected(InspectionReport)
    case routed(id: String, outcome: RouteOutcome)
    case configurationFault(ConfigurationFault)
    case configurationReverted(RevertNotice)
}
