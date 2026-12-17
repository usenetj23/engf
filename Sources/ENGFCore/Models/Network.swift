import Foundation

public enum TransportProtocol: String, Sendable, Codable, CaseIterable, Hashable {
    case tcp, udp, quic, icmp

    public var title: String { self == .icmp ? "ICMP" : rawValue.uppercased() }
    public var wireProtocol: TransportProtocol { self == .quic ? .udp : self }
}

public enum TrafficDirection: String, Sendable, Codable, CaseIterable, Hashable {
    case outgoing, incoming

    public var title: String { self == .outgoing ? "Outgoing" : "Incoming" }
}

public struct NetworkInterface: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable { case wifi, ethernet, vpn, loopback, other }
    public var name: String
    public var kind: Kind

    public init(name: String, kind: Kind) { self.name = name; self.kind = kind }

    public static let wifi = NetworkInterface(name: "en0", kind: .wifi)
    public static let ethernet = NetworkInterface(name: "en5", kind: .ethernet)
    public static let loopback = NetworkInterface(name: "lo0", kind: .loopback)

    public var displayName: String {
        switch kind {
        case .wifi: "Wi-Fi (\(name))"
        case .ethernet: "Ethernet (\(name))"
        case .vpn: "VPN (\(name))"
        case .loopback: "Loopback (\(name))"
        case .other: name == "unknown" || name.isEmpty ? "Unknown" : name
        }
    }
}

public struct GeoLocation: Sendable, Codable, Hashable, Identifiable {
    public var city: String
    public var country: String
    public var countryCode: String
    public var latitude: Double
    public var longitude: Double
    public var region: String?

    public var id: String { "\(countryCode)/\(region ?? "")/\(city)" }
    public init(country: String, countryCode: String, latitude: Double, longitude: Double) {
        self.init(city: "", country: country, countryCode: countryCode, latitude: latitude, longitude: longitude)
    }
    public var isLocal: Bool { countryCode == "LAN" }
    public var shortName: String { isLocal ? "Local network" : (city.isEmpty ? country : "\(city), \(countryCode)") }
    public var placeName: String {
        guard !isLocal else { return "Local network" }
        return [city, region ?? "", country].filter { !$0.isEmpty }.reduce(into: [String]()) { out, part in
            if out.last != part { out.append(part) }
        }.joined(separator: ", ")
    }
    public var longName: String { isLocal ? "Local network" : (city.isEmpty ? country : "\(city), \(country)") }
    public var hasCoordinates: Bool { !isLocal && latitude.isFinite && longitude.isFinite && !(latitude == 0 && longitude == 0) }
    public var hasCity: Bool { !city.isEmpty && !isLocal }

    public init(city: String, country: String, countryCode: String, latitude: Double, longitude: Double, region: String? = nil) {
        self.city = city; self.country = country; self.countryCode = countryCode
        self.latitude = latitude; self.longitude = longitude
        self.region = region.flatMap { $0.isEmpty ? nil : $0 }
    }

    public static let local = GeoLocation(city: "Local", country: "Local network", countryCode: "LAN", latitude: 0, longitude: 0)
}

public struct Endpoint: Sendable, Codable, Hashable {
    public var host: String?
    public var ip: String
    public var port: UInt16
    public var transport: TransportProtocol
    public var geo: GeoLocation?
    public var onLocalSubnet: Bool?
    public var isOnLocalNetwork: Bool { onLocalSubnet == true || geo?.isLocal == true || IPAddress(ip)?.isLocalNetwork == true }
    public var onLink: Bool?
    public var onBroadcast: Bool?
    public var localPort: UInt16?

    public init(host: String?, ip: String, port: UInt16, transport: TransportProtocol, geo: GeoLocation? = nil, onLocalSubnet: Bool? = nil,
                localPort: UInt16? = nil, onLink: Bool? = nil, onBroadcast: Bool? = nil) {
        self.host = host.map(DomainName.normalize); self.ip = ip; self.port = port; self.transport = transport; self.geo = geo
        self.onLocalSubnet = onLocalSubnet
        self.onLink = onLink
        self.onBroadcast = onBroadcast
        self.localPort = localPort
    }

    public func servicePort(_ direction: TrafficDirection) -> UInt16 { direction == .incoming ? localPort ?? port : port }

    public var displayHost: String { host ?? ip }

    public var isAddressUnknown: Bool { ip == "::" || ip == "0.0.0.0" }
    public var serverTitle: String { host ?? (isAddressUnknown ? "an unknown server" : ip) }
    public var ruleServer: ServerMatcher? {
        if let host { return .host(host) }
        return isAddressUnknown ? nil : CIDR(ip).map { .cidr($0) }
    }
    public var subnet: CIDR? {
        guard let address = IPAddress(ip), address.isLocal, !address.isLoopback else { return nil }
        return CIDR("\(address)/\(address.isIPv4 ? 24 : 64)")
    }
    public var portAndProtocol: String { "\(port) \(transport.title)" }
}
