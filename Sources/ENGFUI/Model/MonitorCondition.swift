import Foundation
import ENGFCore

public struct MonitorCondition: Equatable, Sendable, Identifiable, Hashable, Codable {
    public enum Field: String, CaseIterable, Sendable, Identifiable, Codable {
        case application, host, address, port, country, transport, direction
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .application: tr("Application")
            case .host: tr("Host")
            case .address: tr("Address")
            case .port: tr("Port")
            case .country: tr("Country")
            case .transport: tr("Protocol")
            case .direction: tr("Direction")
            }
        }
        public var operators: [Operator] {
            switch self {
            case .application, .host, .address: Operator.allCases
            case .port, .country, .transport, .direction: [.equals, .notEquals]
            }
        }
        public var example: String {
            switch self {
            case .application: "Safari, Zen"
            case .host: "github.com"
            case .address: "151.101."
            case .port: "https, 8000-8100"
            case .country: "PL, Germany"
            case .transport: "tcp, udp, quic"
            case .direction: "incoming"
            }
        }
    }

    public enum Operator: String, CaseIterable, Sendable, Identifiable, Codable {
        case equals, notEquals, contains, notContains, startsWith, endsWith
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .equals: tr("is")
            case .notEquals: tr("is not")
            case .contains: tr("contains")
            case .notContains: tr("does not contain")
            case .startsWith: tr("starts with")
            case .endsWith: tr("ends with")
            }
        }
        var isNegative: Bool { self == .notEquals || self == .notContains }
    }

    public var id = UUID()
    public var field: Field = .application
    public var op: Operator = .equals
    public var text = ""

    public init(field: Field = .application, op: Operator = .equals, text: String = "") {
        self.field = field; self.op = op; self.text = text
    }

    public var values: [String] {
        text.split(whereSeparator: { $0 == "," || $0 == ";" }).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    public var isEmpty: Bool { values.isEmpty }

    public func accepts(_ c: Connection) -> Bool { test?(c) ?? true }

    var test: ((Connection) -> Bool)? {
        let field = field, isNegative = op.isNegative, wanted = values.map { $0.lowercased() }
        guard !wanted.isEmpty else { return nil }
        if field == .port, op == .equals || op == .notEquals {
            let ports = wanted.flatMap(Self.ports)
            return { c in ports.contains { $0.contains(c.servicePort) } != isNegative }
        }
        let matches: (String, String) -> Bool = switch op {
        case .equals, .notEquals: { $0 == $1 }
        case .contains, .notContains: { $0.contains($1) }
        case .startsWith: { $0.hasPrefix($1) }
        case .endsWith: { $0.hasSuffix($1) }
        }
        return { c in
            let candidates = Self.candidates(field, c)
            return wanted.contains { value in candidates.contains { matches($0, value) } } != isNegative
        }
    }

    static func candidates(_ field: Field, _ c: Connection) -> [String] {
        switch field {
        case .application: [c.app.name.lowercased()] + (c.app.bundleID.map { [$0.lowercased()] } ?? [])
        case .host: [(c.endpoint.host ?? "").lowercased()]
        case .address: [c.endpoint.ip.lowercased()]
        case .port: [String(c.servicePort)]
        case .country:
            c.endpoint.geo.map { [$0.countryCode.lowercased(), $0.country.lowercased(), $0.countryTitle.lowercased()] } ?? ["unknown", "??"]
        case .transport: [c.endpoint.transport.rawValue, c.endpoint.transport.wireProtocol.rawValue]
        case .direction: c.direction == .incoming ? ["incoming", "in"] : ["outgoing", "out"]
        }
    }

    static func ports(_ value: String) -> [ClosedRange<UInt16>] {
        if let n = UInt16(value) { return [n...n] }
        let parts = value.split(separator: "-").map { UInt16($0.trimmingCharacters(in: .whitespaces)) }
        if parts.count == 2, let a = parts[0], let b = parts[1], a <= b { return [a...b] }
        return PortServices.ports(named: value).map { $0...$0 }
    }

    public var summary: String { "\(field.title) \(op.title) \(values.joined(separator: tr(" or ")))" }

    public static func value(of field: Field, in c: Connection) -> (value: String, display: String)? {
        switch field {
        case .application: return (c.app.name, c.app.name)
        case .host: return c.endpoint.host.map { ($0, $0) }
        case .address: return (c.endpoint.ip, c.endpoint.ip)
        case .port: return (String(c.servicePort), PortServices.display(c.servicePort))
        case .country:
            guard let geo = c.endpoint.geo, !geo.isLocal, geo.countryCode != "??" else { return nil }
            return (geo.countryCode, geo.countryTitle)
        case .transport: return (c.endpoint.transport.rawValue, c.endpoint.transport.title)
        case .direction: return (c.direction.rawValue, c.direction.title)
        }
    }
}

extension AppModel {
    public func addMonitorCondition(_ field: MonitorCondition.Field, _ op: MonitorCondition.Operator = .equals, value: String) {
        if let i = monitorFilter.conditions.firstIndex(where: { $0.field == field && $0.op == op }) {
            if !monitorFilter.conditions[i].values.contains(where: { $0.caseInsensitiveCompare(value) == .orderedSame }) {
                monitorFilter.conditions[i].text = (monitorFilter.conditions[i].values + [value]).joined(separator: ", ")
            }
        } else {
            monitorFilter.conditions.append(MonitorCondition(field: field, op: op, text: value))
        }
    }

    public func saveMonitorCondition(_ condition: MonitorCondition) {
        if let i = monitorFilter.conditions.firstIndex(where: { $0.id == condition.id }) {
            monitorFilter.conditions[i] = condition
        } else {
            monitorFilter.conditions.append(condition)
        }
    }

    public func monitorChoices(for field: MonitorCondition.Field) -> [(value: String, title: String)] {
        let seen = monitorConnections()
        var counts: [String: (title: String, n: Int)] = [:]
        for c in seen {
            guard let item = MonitorCondition.value(of: field, in: c), field != .address else { continue }
            let key = field == .host ? DomainName.baseDomain(of: item.value) : item.value
            let title = field == .country ? "\(CountryFlagText.emoji(item.value)) \(item.display)" : (field == .host ? key : item.display)
            counts[key] = (title, (counts[key]?.n ?? 0) + 1)
        }
        let sorted = counts.sorted { ($1.value.n, $0.key) < ($0.value.n, $1.key) }.prefix(60)
        return field == .country || field == .application || field == .transport || field == .direction
            ? sorted.map { ($0.key, $0.value.title) }.sorted { $0.1.localizedCaseInsensitiveCompare($1.1) == .orderedAscending }
            : sorted.map { ($0.key, $0.value.title) }
    }
}
