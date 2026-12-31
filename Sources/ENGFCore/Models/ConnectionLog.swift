import Foundation

public struct LogEntry: Sendable, Hashable, Identifiable {
    public var id: Int64
    public var at: Date
    public var appID: String
    public var appName: String
    public var action: RuleAction
    public var host: String
    public var ip: String
    public var port: UInt16
    public var transport: TransportProtocol
    public var direction: TrafficDirection
    public var interface: String
    public var country: String
    public var reason: String
    public var pid: Int32
    public var localPort: UInt16
    public var ruleID: UUID?
    public var bundleID: String
    public var path: String
    public var signature: String
    public var userID: UInt32?
    public var startedBy: String
    public var route: RouteOutcome?
    public var startedFrom: [String]

    public init(id: Int64 = 0, at: Date, appID: String, appName: String, action: RuleAction, host: String, ip: String,
                port: UInt16, transport: TransportProtocol, direction: TrafficDirection, interface: String,
                country: String, reason: String, pid: Int32 = 0, localPort: UInt16 = 0, ruleID: UUID? = nil,
                bundleID: String = "", path: String = "", signature: String = "", userID: UInt32? = nil, startedBy: String = "",
                route: RouteOutcome? = nil, startedFrom: [String] = []) {
        self.id = id; self.at = at; self.appID = appID; self.appName = appName; self.action = action; self.host = host
        self.ip = ip; self.port = port; self.transport = transport; self.direction = direction
        self.interface = interface; self.country = country; self.reason = reason
        self.pid = pid; self.localPort = localPort; self.ruleID = ruleID; self.bundleID = bundleID
        self.path = path; self.signature = signature; self.userID = userID; self.startedBy = startedBy
        self.route = route; self.startedFrom = Self.chain(Self.chainText(startedFrom))
    }

    public var connectionID: String {
        let service = direction == .incoming && localPort > 0 ? localPort : port
        return "\(appID)|\(host)|\(service)|\(transport.rawValue)|\(direction.rawValue)"
    }

    public init(_ c: Connection) {
        self.init(at: c.lastSeen, appID: c.app.id, appName: c.app.name, action: c.verdict.action,
                  host: c.endpoint.displayHost, ip: c.endpoint.ip, port: c.endpoint.port, transport: c.endpoint.transport,
                  direction: c.direction, interface: c.interface.name, country: c.endpoint.geo?.countryCode ?? "",
                  reason: c.verdict.reason, pid: c.pid ?? 0, localPort: c.endpoint.localPort ?? 0,
                  ruleID: c.verdict.matchedRuleID, bundleID: c.app.bundleID ?? "", path: c.app.path,
                  signature: c.app.signing.storedSummary, userID: c.app.userID,
                  startedBy: c.app.startedByPath ?? c.app.responsible?.path ?? c.app.ancestors?.first?.path ?? "", route: c.route,
                  startedFrom: c.app.ancestors?.map(\.path) ?? [])
    }

    public var startedByName: String { Self.programName(startedBy) }

    public static func programName(_ path: String) -> String {
        let parts = path.split(separator: "/")
        guard let bundle = parts.first(where: { $0.hasSuffix(".app") }) else {
            return VersionedPath.programName(path) ?? parts.last.map(String.init) ?? ""
        }
        return String(bundle.dropLast(4))
    }

    public static let chainLimit = 8

    public static func chainText(_ paths: [String]) -> String {
        paths.filter { !$0.isEmpty }.prefix(chainLimit).map { path in
            String(path.map { $0.isNewline ? "\u{2424}" : $0 })
        }.joined(separator: "\n")
    }

    public static func chain(_ text: String) -> [String] {
        text.split(separator: "\n").prefix(chainLimit).map(String.init)
    }

    public static let maximumKept = 200_000

    public static func csv(_ entries: [LogEntry], header: Bool = true) -> String {
        var text = header ? CSV.line(["time", "action", "application", "host", "address", "port", "protocol", "direction",
                             "interface", "country", "reason", "pid", "local_port", "rule_id", "bundle_id", "path",
                             "signature", "user_id", "route", "route_rule_id", "started_by", "started_from"]) : ""
        for e in entries {
            text += CSV.line([e.at.formatted(.iso8601), e.action.rawValue, e.appName, e.host, e.ip, String(e.port),
                              e.transport.rawValue, e.direction.rawValue, e.interface, e.country, e.reason,
                              e.pid == 0 ? "" : String(e.pid), e.localPort == 0 ? "" : String(e.localPort),
                              e.ruleID?.uuidString ?? "", e.bundleID, e.path, e.signature, e.userID.map { String($0) } ?? "",
                              e.route.map { route in Localization.inEnglish { route.text } } ?? "", e.route?.ruleID?.uuidString ?? "", e.startedBy, e.startedFrom.joined(separator: "\n")])
        }
        return text
    }
}

public enum LogField: String, Sendable, Codable, CaseIterable, Hashable {
    case application, host, address, port, transport, direction, country, interface, reason

    public var title: String {
        switch self {
        case .application: tr("Application")
        case .host: tr("Host")
        case .address: tr("Address")
        case .port: tr("Port")
        case .transport: tr("Protocol")
        case .direction: tr("Direction")
        case .country: tr("Country")
        case .interface: tr("Interface")
        case .reason: tr("Reason")
        }
    }
}

public struct LogCriterion: Sendable, Codable, Hashable, Identifiable {
    public var field: LogField
    public var value: String
    public var id: String { "\(field.rawValue)=\(value)" }

    public init(field: LogField, value: String) { self.field = field; self.value = value }
}

public extension LogEntry {
    func value(of field: LogField) -> String {
        switch field {
        case .application: appName
        case .host: host
        case .address: ip
        case .port: String(port)
        case .transport: transport.rawValue
        case .direction: direction.rawValue
        case .country: country
        case .interface: interface
        case .reason: reason
        }
    }

    func displayValue(of field: LogField) -> String {
        switch field {
        case .transport: transport.title
        case .direction: direction.title
        case .port: PortServices.display(port)
        default: value(of: field)
        }
    }
}

public struct LogQuery: Sendable, Codable, Hashable {
    public var action: RuleAction?
    public var text: String
    public var criteria: [LogCriterion]
    public var routed: Bool
    public var droppedByInspection: Bool

    public init(action: RuleAction? = nil, text: String = "", criteria: [LogCriterion] = [], routed: Bool = false,
                droppedByInspection: Bool = false) {
        self.action = action; self.text = text; self.criteria = criteria
        self.routed = routed; self.droppedByInspection = droppedByInspection
    }

    private enum CodingKeys: String, CodingKey { case action, text, criteria }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        action = try c.decodeIfPresent(RuleAction.self, forKey: .action)
        text = try c.decodeIfPresent(String.self, forKey: .text) ?? ""
        criteria = try c.decodeIfPresent([LogCriterion].self, forKey: .criteria) ?? []
        routed = false
        droppedByInspection = false
    }

    public func values(of field: LogField) -> [String] { criteria.filter { $0.field == field }.map(\.value) }

    public func filtering(_ field: LogField, to value: String) -> LogQuery {
        var copy = self
        copy.criteria.removeAll { $0.field == field }
        copy.criteria.append(LogCriterion(field: field, value: value))
        return copy
    }

    public func including(_ field: LogField, _ value: String) -> LogQuery {
        var copy = self
        let criterion = LogCriterion(field: field, value: value)
        if !copy.criteria.contains(criterion) { copy.criteria.append(criterion) }
        return copy
    }

    public func removing(_ criterion: LogCriterion) -> LogQuery {
        var copy = self
        copy.criteria.removeAll { $0 == criterion }
        return copy
    }

    static let separator = "\u{1F}"

    func bound(_ field: LogField) -> String? {
        let chosen = values(of: field).map { $0.replacingOccurrences(of: Self.separator, with: "") }
        return chosen.isEmpty ? nil : Self.separator + chosen.joined(separator: Self.separator) + Self.separator
    }
}

public struct SavedLogFilter: Sendable, Codable, Hashable, Identifiable {
    public var name: String
    public var query: LogQuery
    public var id: String { name }

    public init(name: String, query: LogQuery) {
        self.name = name; self.query = query
    }
}
