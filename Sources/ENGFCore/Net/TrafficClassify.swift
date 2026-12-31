import ENGFRust

public enum TrafficCategory: String, Sendable, Hashable, CaseIterable {
    case safe, tracking, cdn, dns, admin, unknown

    public init(host: String?, port: UInt16) {
        var host = host ?? ""
        let kinds: [TrafficCategory] = [.unknown, .safe, .tracking, .cdn, .dns, .admin]
        self = kinds[Int(host.withUTF8 { engf_traffic_kind($0.baseAddress, $0.count, port) })]
    }

    public static func service(port: UInt16, transport: TransportProtocol) -> String {
        if port == 443, transport == .udp || transport == .quic { return "QUIC/HTTP3" }
        let names: [UInt16: String] = [3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"]
        return names[port] ?? PortServices.name(for: port)?.uppercased() ?? transport.title
    }
}
