import Foundation

public enum ConnectionState: String, Sendable, Codable, Hashable {
    case established, closed, blocked, datagram

    fileprivate var words: String {
        switch self {
        case .established: tr("Established")
        case .closed: tr("Closed")
        case .blocked: tr("Blocked before connect")
        case .datagram: tr("Datagram")
        }
    }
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
    public var refusals: Refusals?

    public init(id: String? = nil, app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection = .outgoing,
                interface: NetworkInterface = .wifi, state: ConnectionState = .established, bytesSent: UInt64 = 0,
                bytesReceived: UInt64 = 0, connectionCount: Int = 1, firstSeen: Date = Date(), lastSeen: Date? = nil,
                establishedAt: Date? = nil, isLive: Bool = false, pid: Int32? = nil, verdict: Verdict) {
        self.id = id ?? Self.makeID(app: app, endpoint: endpoint, direction: direction)
        (self.app, self.endpoint, self.direction, self.interface, self.state) = (app, endpoint, direction, interface, state)
        (self.bytesSent, self.bytesReceived, self.connectionCount) = (bytesSent, bytesReceived, connectionCount)
        (self.firstSeen, self.lastSeen, self.establishedAt) = (firstSeen, lastSeen ?? firstSeen, establishedAt)
        (self.isLive, self.pid, self.verdict) = (isLive, pid, verdict)
    }

    public static func makeID(app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection) -> String {
        [app.id, endpoint.displayHost, String(endpoint.servicePort(direction)), endpoint.transport.rawValue, direction.rawValue]
            .joined(separator: "|")
    }

    public var servicePort: UInt16 { endpoint.servicePort(direction) }
    public var isDenied: Bool { verdict.action == .deny }

    public func stateDescription(now: Date = Date()) -> String {
        guard state == .established, let since = establishedAt else { return state.words }
        let age = Formatting.relativeTime(from: since, to: now, nowLabel: "")
        return age.isEmpty ? tr("Established just now") : tr("Established for \(age)")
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
    case suspect(SuspectConnection)
}
