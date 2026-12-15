import Foundation

public struct PendingAlert: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var createdAt: Date
    public var app: AppIdentity
    public var endpoint: Endpoint
    public var direction: TrafficDirection
    public var interface: NetworkInterface
    public var pid: Int32?
    public var attemptCount: Int

    public init(id: UUID = UUID(), createdAt: Date = Date(), app: AppIdentity, endpoint: Endpoint,
                direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi, pid: Int32? = nil, attemptCount: Int = 1) {
        self.id = id; self.createdAt = createdAt; self.app = app; self.endpoint = endpoint; self.direction = direction
        self.interface = interface; self.pid = pid; self.attemptCount = attemptCount
    }

    public var dedupeKey: String {
        "\(app.id)|\(endpoint.displayHost)|\(endpoint.servicePort(direction))|\(direction.rawValue)|\(endpoint.transport.wireProtocol.rawValue)"
            + (app.startedByPath.map { "|by \($0)" } ?? "")
            + (app.script.map { "|running \($0.path) \($0.sha256 ?? $0.stamp ?? "")" } ?? "")
    }

    public var detailLine: String {
        var s = "\(direction.title), \(endpoint.transport.title) port \(PortServices.display(endpoint.servicePort(direction)))"
        if let helper = app.helperName { s += ", via \(helper)" }
        return s
    }

    public var request: ConnectionRequest { ConnectionRequest(app: app, endpoint: endpoint, direction: direction, interface: interface) }
}

public struct AlertDecision: Sendable, Codable, Hashable {
    public enum ServerScope: Sendable, Codable, Hashable, RawRepresentable {
        case host, domain, any
        case subnet
        case localNetwork
        case group(UUID)

        public init?(rawValue: String) {
            switch rawValue {
            case "host": self = .host
            case "domain": self = .domain
            case "any": self = .any
            case "subnet": self = .subnet
            case "localNetwork": self = .localNetwork
            default:
                guard rawValue.hasPrefix("group:"), let id = UUID(uuidString: String(rawValue.dropFirst(6))) else { return nil }
                self = .group(id)
            }
        }

        public var rawValue: String {
            switch self {
            case .host: "host"
            case .domain: "domain"
            case .any: "any"
            case .subnet: "subnet"
            case .localNetwork: "localNetwork"
            case .group(let id): "group:\(id.uuidString)"
            }
        }

        public static let defaults: [ServerScope] = [.host, .domain, .any]

        public init(from decoder: Decoder) throws {
            let text = try decoder.singleValueContainer().decode(String.self)
            guard let scope = ServerScope(rawValue: text) else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Unknown server scope \(text)"))
            }
            self = scope
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.singleValueContainer()
            try c.encode(rawValue)
        }
    }
    public enum PortScope: String, Sendable, Codable, CaseIterable, Hashable { case one, any }
    public enum Remember: String, Sendable, Codable, CaseIterable, Hashable {
        case once, minute1, minutes5, minutes10, minutes15, minutes30, hour, hours2, day, week, days30, untilLogout, untilRestart, untilQuit, forever
        public var title: String {
            switch self {
            case .once: "Once"
            case .minute1: "1 Minute"
            case .minutes5: "5 Minutes"
            case .minutes10: "10 Minutes"
            case .minutes15: "15 Minutes"
            case .minutes30: "30 Minutes"
            case .hour: "1 Hour"
            case .hours2: "2 Hours"
            case .day: "24 Hours"
            case .week: "1 Week"
            case .days30: "30 Days"
            case .untilLogout: "Until Logout"
            case .untilRestart: "Until Restart"
            case .untilQuit: "Until Quit"
            case .forever: "Forever"
            }
        }
        public var duration: TimeInterval? {
            switch self {
            case .minute1: 60
            case .minutes5: 300
            case .minutes10: 600
            case .minutes15: 900
            case .minutes30: 1_800
            case .hour: 3_600
            case .hours2: 7_200
            case .day: 86_400
            case .week: 604_800
            case .days30: 2_592_000
            case .once, .untilLogout, .untilRestart, .untilQuit, .forever: nil
            }
        }
    }

    public enum Origin: String, Sendable, Codable, Hashable {
        case user
        case alertsOff
        case queueFull
        case firstStart
    }

    public var action: RuleAction
    public var serverScope: ServerScope
    public var portScope: PortScope
    public var remember: Remember
    public var origin: Origin
    public var notes: String?
    public var starter: AppRef?
    public var script: ScriptRef?
    public var onlyThisProfile: Bool?

    public init(action: RuleAction, serverScope: ServerScope = .domain, portScope: PortScope = .one, remember: Remember = .forever,
                origin: Origin = .user, notes: String? = nil) {
        self.notes = notes
        self.action = action; self.serverScope = serverScope; self.portScope = portScope; self.remember = remember; self.origin = origin
    }

    public static func quick(_ action: RuleAction) -> AlertDecision { AlertDecision(action: action) }

    private var lacksPin: Bool { action == .allow && script.map { !$0.canBeAllowed } == true }

    private func lacksServer(_ alert: PendingAlert) -> Bool { serverScope != .any && alert.endpoint.ruleServer == nil && alert.endpoint.isAddressUnknown }

    public func makeRule(for alert: PendingAlert, groupID: UUID, now: Date = Date()) -> Rule? {
        guard remember != .once, !lacksServer(alert) else { return nil }
        guard !lacksPin else { return nil }
        let server: ServerMatcher
        switch serverScope {
        case .any: server = .any
        case .localNetwork: server = .network(.localNetwork)
        case .group(let id): server = .group(id)
        case .subnet:
            if let c = alert.endpoint.subnet { server = .cidr(c) } else { server = .any }
        case .host:
            if let h = alert.endpoint.host { server = .host(h) } else if let c = CIDR(alert.endpoint.ip) { server = .cidr(c) } else { server = .any }
        case .domain:
            if let h = alert.endpoint.host { server = .domain(DomainName.baseDomain(of: h)) }
            else if let c = CIDR(alert.endpoint.ip) { server = .cidr(c) } else { server = .any }
        }
        let number = alert.endpoint.servicePort(alert.direction)
        let port: PortMatcher = portScope == .one && number != 0 ? .single(number) : .any
        var cond = RuleCondition(app: .app(alert.app.ref()), server: server, port: port, transport: transport(for: alert),
                                 direction: alert.direction == .incoming ? .incoming : .outgoing, via: starter)
        cond.script = script
        let session: RuleLifetime = switch remember {
        case .untilQuit: .untilQuit
        case .untilLogout: .untilLogout
        case .untilRestart: .untilRestart
        default: .forever
        }
        let lifetime: RuleLifetime = remember.duration.map { .until(now.addingTimeInterval($0)) } ?? session
        return Rule(notes: notes?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "", action: action, condition: cond, createdAt: now, lifetime: lifetime, groupID: groupID)
    }

    private func transport(for alert: PendingAlert) -> TransportMatcher {
        portScope == .one ? TransportMatcher(rawValue: alert.endpoint.transport.wireProtocol.rawValue) ?? .any : .any
    }

    public func summary(for alert: PendingAlert) -> String {
        let server: String
        switch serverScope {
        case .host: server = alert.endpoint.serverTitle
        case .domain: server = alert.endpoint.host.map { "any server in \(DomainName.baseDomain(of: $0))" } ?? alert.endpoint.serverTitle
        case .any: server = "any server"
        case .subnet: server = alert.endpoint.subnet.map { "any server in \($0)" } ?? alert.endpoint.serverTitle
        case .localNetwork: server = "the local network"
        case .group: server = "a host group"
        }
        let number = alert.endpoint.servicePort(alert.direction), wire = alert.endpoint.transport.wireProtocol.title
        let port = portScope == .one ? (number == 0 ? "over \(wire)" : "on \(wire) port \(number)") : "on any port"
        let dur: String
        switch lacksServer(alert) || lacksPin ? .once : remember {
        case .once: dur = "for this connection only"
        case .minute1, .minutes5, .minutes10, .minutes15, .minutes30, .hour, .hours2, .day, .week, .days30: dur = "for \(remember.title.lowercased())"
        case .untilLogout: dur = "until you log out"
        case .untilRestart: dur = "until the next restart"
        case .untilQuit: dur = "until \(alert.app.name) quits"
        case .forever: dur = "from now on"
        }
        let via = (script.map { " running \($0.name)" } ?? "") + (starter.map { " when started by \($0.name)" } ?? "")
        return "Your choice applies to \(alert.app.name)\(via) → \(server), \(port), \(dur)."
    }
}
