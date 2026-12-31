import Foundation

public struct PendingAlert: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var createdAt: Date
    public var app: AppIdentity
    public var endpoint: Endpoint
    public var direction: TrafficDirection
    public var interface: NetworkInterface
    public var pid: Int32?
    public var pidVersion: Int32?
    public var attemptCount: Int
    public var suspicion: SuspicionReason?

    public init(id: UUID = UUID(), createdAt: Date = Date(), app: AppIdentity, endpoint: Endpoint,
                direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi, pid: Int32? = nil, attemptCount: Int = 1) {
        (self.id, self.createdAt, self.app, self.endpoint) = (id, createdAt, app, endpoint)
        (self.direction, self.interface, self.pid, self.attemptCount) = (direction, interface, pid, attemptCount)
    }

    public var dedupeKey: String {
        "\(app.id)|\(endpoint.displayHost)|\(endpoint.servicePort(direction))|\(direction.rawValue)|\(endpoint.transport.wireProtocol.rawValue)"
            + (app.startedByPath.map { "|by \($0)" } ?? "")
            + (app.script.map { "|running \($0.path) \($0.sha256 ?? $0.stamp ?? "")" } ?? "")
            + (suspicion.map { "|\($0.rawValue)" } ?? "")
    }

    public var detailLine: String {
        let port = PortServices.display(endpoint.servicePort(direction))
        return [direction.title, tr("\(endpoint.transport.title) port \(port)"), app.helperName.map { tr("via \($0)") }]
            .compactMap { $0 }.joined(separator: ", ")
    }

    public var request: ConnectionRequest { ConnectionRequest(app: app, endpoint: endpoint, direction: direction, interface: interface) }
}

public struct AlertDecision: Sendable, Codable, Hashable {
    public enum ServerScope: Sendable, Codable, Hashable, RawRepresentable {
        case host, domain, any
        case within(String)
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
                if rawValue.hasPrefix("within:") {
                    let domain = DomainName.normalize(String(rawValue.dropFirst(7)))
                    guard DomainName.isValid(domain), DomainName.labelCount(domain) > 1 else { return nil }
                    self = .within(domain)
                    return
                }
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
            case .within(let domain): "within:\(domain)"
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
            case .once: tr("Once")
            case .minute1: tr("1 Minute")
            case .minutes5: tr("5 Minutes")
            case .minutes10: tr("10 Minutes")
            case .minutes15: tr("15 Minutes")
            case .minutes30: tr("30 Minutes")
            case .hour: tr("1 Hour")
            case .hours2: tr("2 Hours")
            case .day: tr("24 Hours")
            case .week: tr("1 Week")
            case .days30: tr("30 Days")
            case .untilLogout: tr("Until Logout")
            case .untilRestart: tr("Until Restart")
            case .untilQuit: tr("Until Quit")
            case .forever: tr("Forever")
            }
        }
        public var duration: TimeInterval? { Self.seconds[self] }

        private static let seconds: [Remember: TimeInterval] = [
            .minute1: 60, .minutes5: 300, .minutes10: 600, .minutes15: 900, .minutes30: 1_800, .hour: 3_600, .hours2: 7_200,
            .day: 86_400, .week: 604_800, .days30: 2_592_000,
        ]

        func lifetime(from now: Date) -> RuleLifetime {
            if let duration { return .until(now.addingTimeInterval(duration)) }
            switch self {
            case .untilQuit: return .untilQuit
            case .untilLogout: return .untilLogout
            case .untilRestart: return .untilRestart
            default: return .forever
            }
        }

        func period(quitting app: String) -> String {
            switch self {
            case .once: tr("for this connection only")
            case .untilLogout: tr("until you log out")
            case .untilRestart: tr("until the next restart")
            case .untilQuit: tr("until \(app) quits")
            case .forever: tr("from now on")
            case .minute1: tr("for 1 minute")
            case .minutes5: tr("for 5 minutes")
            case .minutes10: tr("for 10 minutes")
            case .minutes15: tr("for 15 minutes")
            case .minutes30: tr("for 30 minutes")
            case .hour: tr("for 1 hour")
            case .hours2: tr("for 2 hours")
            case .day: tr("for 24 hours")
            case .week: tr("for 1 week")
            case .days30: tr("for 30 days")
            }
        }
    }

    public enum Origin: String, Sendable, Codable, Hashable {
        case user
        case alertsOff
        case queueFull
        case firstStart
        case watched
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
        (self.action, self.serverScope, self.portScope, self.remember) = (action, serverScope, portScope, remember)
        (self.origin, self.notes) = (origin, notes)
    }

    public static func quick(_ action: RuleAction) -> AlertDecision { AlertDecision(action: action) }

    private var lacksPin: Bool { action == .allow && script.map { !$0.canBeAllowed } == true }

    private func lacksServer(_ alert: PendingAlert) -> Bool { serverScope != .any && alert.endpoint.ruleServer == nil && alert.endpoint.isAddressUnknown }

    private func isForOnce(_ alert: PendingAlert) -> Bool {
        remember == .once || lacksServer(alert) || lacksPin || (action == .allow && alert.suspicion != nil)
    }

    public func makeRule(for alert: PendingAlert, groupID: UUID, now: Date = Date()) -> Rule? {
        guard !isForOnce(alert) else { return nil }
        let number = alert.endpoint.servicePort(alert.direction)
        let port: PortMatcher = portScope == .one && number != 0 ? .single(number) : .any
        var condition = RuleCondition(app: .app(alert.app.ref()), server: server(for: alert.endpoint), port: port,
                                      transport: transport(for: alert), direction: alert.direction == .incoming ? .incoming : .outgoing,
                                      via: starter)
        condition.script = script
        return Rule(notes: notes?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "", action: action, condition: condition,
                    createdAt: now, lifetime: remember.lifetime(from: now), groupID: groupID)
    }

    private func server(for endpoint: Endpoint) -> ServerMatcher {
        let address = CIDR(endpoint.ip).map(ServerMatcher.cidr)
        switch serverScope {
        case .any: return .any
        case .localNetwork: return .network(.localNetwork)
        case .group(let id): return .group(id)
        case .subnet: return endpoint.subnet.map(ServerMatcher.cidr) ?? .any
        case .host: return endpoint.host.map(ServerMatcher.host) ?? address ?? .any
        case .domain: return endpoint.host.map { .domain(DomainName.baseDomain(of: $0)) } ?? address ?? .any
        case .within(let domain): return endpoint.host.map { DomainName.matches(host: $0, domain: domain) ? .domain(domain) : .host($0) } ?? address ?? .any
        }
    }

    private func transport(for alert: PendingAlert) -> TransportMatcher {
        portScope == .one ? TransportMatcher(rawValue: alert.endpoint.transport.wireProtocol.rawValue) ?? .any : .any
    }

    public func summary(for alert: PendingAlert) -> String {
        let endpoint = alert.endpoint
        let server = switch serverScope {
        case .any: tr("any server")
        case .localNetwork: tr("the local network")
        case .group: tr("a host group")
        case .host: endpoint.serverTitle
        case .domain: endpoint.host.map { tr("any server in \(DomainName.baseDomain(of: $0))") } ?? endpoint.serverTitle
        case .within(let domain): endpoint.host.map { DomainName.matches(host: $0, domain: domain) } == true ? tr("any server in \(domain)") : endpoint.serverTitle
        case .subnet: endpoint.subnet.map { tr("any server in \(String(describing: $0))") } ?? endpoint.serverTitle
        }
        let number = endpoint.servicePort(alert.direction), wire = endpoint.transport.wireProtocol.title
        let port = portScope == .any ? tr("on any port") : number == 0 ? tr("over \(wire)") : tr("on \(wire) port \(String(number))")
        let period = (isForOnce(alert) ? .once : remember).period(quitting: alert.app.name)
        let (from, to) = alert.direction == .incoming ? (server, who(alert.app.name)) : (who(alert.app.name), server)
        return tr("Your choice applies to \(from) → \(to), \(port), \(period).")
    }

    private func who(_ app: String) -> String {
        switch (script?.name, starter?.name) {
        case (nil, nil): app
        case (let script?, nil): tr("\(app) running \(script)")
        case (nil, let starter?): tr("\(app) when started by \(starter)")
        case (let script?, let starter?): tr("\(app) running \(script) when started by \(starter)")
        }
    }
}
