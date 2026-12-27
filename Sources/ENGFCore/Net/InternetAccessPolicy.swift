import Foundation

public struct InternetAccessPolicy: Sendable, Equatable {
    public static let maxBytes = 512 * 1024
    public static let maxConnections = 200
    public static let maxServices = 100
    public static let maxText = 1_000

    public enum Relevance: Sendable, Equatable { case essential, normal }

    public struct Connection: Sendable, Equatable {
        public var isIncoming: Bool
        public var hosts: [String]
        public var transport: TransportProtocol?
        public var ports: [ClosedRange<UInt16>]
        public var relevance: Relevance
        public var purpose: String
        public var denyConsequences: String?
    }

    public struct Service: Sendable, Equatable {
        public var identifier: String?
        public var name: String
        public var purpose: String
    }

    public var developerName: String?
    public var applicationDescription: String
    public var connections: [Connection]
    public var services: [Service]

    public init?(data: Data) {
        guard data.count <= Self.maxBytes, let root = (try? PropertyListSerialization.propertyList(from: data, format: nil))
                ?? (try? JSONSerialization.jsonObject(with: data)),
              let dictionary = root as? [String: Any], let description = Self.text(dictionary["ApplicationDescription"]) else { return nil }
        applicationDescription = description
        developerName = Self.text(dictionary["DeveloperName"])
        connections = Array(((dictionary["Connections"] as? [[String: Any]]) ?? []).compactMap(Self.connection).prefix(Self.maxConnections))
        services = Array(((dictionary["Services"] as? [[String: Any]]) ?? []).compactMap { entry in
            guard let name = Self.text(entry["Name"]), let purpose = Self.text(entry["Purpose"]) else { return nil }
            return Service(identifier: Self.text(entry["Identifier"]), name: name, purpose: purpose)
        }.prefix(Self.maxServices))
    }

    public func localized(_ translate: (String) -> String) -> InternetAccessPolicy {
        var copy = self
        func t(_ s: String) -> String { Self.clean(translate(s)) ?? s }
        copy.applicationDescription = t(applicationDescription)
        copy.connections = connections.map { var c = $0; c.purpose = t(c.purpose); c.denyConsequences = c.denyConsequences.map(t); return c }
        copy.services = services.map { var v = $0; v.purpose = t(v.purpose); return v }
        return copy
    }

    private static func text(_ value: Any?) -> String? {
        (value as? String).flatMap(clean)
    }

    private static func clean(_ string: String) -> String? {
        let clean = String(String.UnicodeScalarView(string.unicodeScalars.filter { ![.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory) }.prefix(maxText)))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return clean.isEmpty ? nil : clean
    }

    private static func connection(_ entry: [String: Any]) -> Connection? {
        guard let host = text(entry["Host"]), let purpose = text(entry["Purpose"]) else { return nil }
        let hosts = host.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }
        guard !hosts.isEmpty else { return nil }
        return Connection(isIncoming: entry["IsIncoming"] as? Bool ?? false, hosts: hosts,
                          transport: (entry["NetworkProtocol"] as? String).flatMap { TransportProtocol(rawValue: $0.lowercased()) },
                          ports: ports(entry["Port"] as? String),
                          relevance: (entry["Relevance"] as? String)?.lowercased() == "essential" ? .essential : .normal,
                          purpose: purpose, denyConsequences: text(entry["DenyConsequences"]))
    }

    private static func ports(_ text: String?) -> [ClosedRange<UInt16>] {
        (text ?? "").split(separator: ",").compactMap { part in
            let ends = part.split(separator: "-").compactMap { UInt16($0.trimmingCharacters(in: .whitespaces)) }
            switch ends.count {
            case 1: return ends[0]...ends[0]
            case 2 where ends[0] <= ends[1]: return ends[0]...ends[1]
            default: return nil
            }
        }
    }

    public func entry(host: String?, ip: String, port: UInt16, transport: TransportProtocol, incoming: Bool) -> Connection? {
        let name = host.map(DomainName.normalize)
        let address = IPAddress(ip)
        var best: (entry: Connection, rank: (Int, Int, Int))?
        for entry in connections where entry.isIncoming == incoming
            && (entry.transport == nil || entry.transport == transport.wireProtocol)
            && (entry.ports.isEmpty || entry.ports.contains { $0.contains(port) }) {
            guard let server = entry.hosts.compactMap({ Self.rank($0, name: name, address: address) }).max(by: <) else { continue }
            let rank = (server.0, server.1, (entry.ports.isEmpty ? 0 : 1) + (entry.transport == nil ? 0 : 1))
            if best.map({ $0.rank < rank }) ?? true { best = (entry, rank) }
        }
        return best?.entry
    }

    private static func rank(_ pattern: String, name: String?, address: IPAddress?) -> (Int, Int)? {
        if pattern == "*" || pattern == "=*" { return (0, 0) }
        if pattern.hasPrefix("=") || pattern == "local-net" || pattern == "bpf" { return nil }
        if let cidr = CIDR(pattern) {
            guard let address, cidr.contains(address) else { return nil }
            return cidr.isSingleAddress ? (3, 0) : (1, cidr.prefixLength)
        }
        guard let name else { return nil }
        if pattern.hasPrefix("*.") {
            let domain = String(pattern.dropFirst(2))
            return name == domain || name.hasSuffix("." + domain) ? (2, DomainName.labelCount(domain)) : nil
        }
        return name == pattern ? (3, 0) : nil
    }
}
