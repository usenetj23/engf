import Foundation

public enum TransportProtocol: String, Sendable, Codable, CaseIterable, Hashable {
    case tcp, udp, quic, icmp

    public var wireProtocol: TransportProtocol { self == .quic ? .udp : self }
    public var title: String { rawValue.uppercased() }
}

public enum TrafficDirection: String, Sendable, Codable, CaseIterable, Hashable {
    case outgoing, incoming

    public var title: String { shown(storedTitle) }
    public var storedTitle: String { self == .outgoing ? Self.outgoingTitle : Self.incomingTitle }
    private static let outgoingTitle = stored("Outgoing"), incomingTitle = stored("Incoming")
}

public struct NetworkInterface: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable {
        case wifi, ethernet, vpn, loopback, other

        fileprivate var label: String? {
            switch self { case .wifi: "Wi-Fi"; case .ethernet: "Ethernet"; case .vpn: "VPN"; case .loopback: tr("Loopback"); case .other: nil }
        }
    }

    public var name: String
    public var kind: Kind

    public init(name: String, kind: Kind) { (self.name, self.kind) = (name, kind) }

    public static let wifi = NetworkInterface(name: "en0", kind: .wifi)
    public static let ethernet = NetworkInterface(name: "en5", kind: .ethernet)
    public static let loopback = NetworkInterface(name: "lo0", kind: .loopback)

    public var displayName: String {
        if let label = kind.label { return "\(label) (\(name))" }
        return name.isEmpty || name == "unknown" ? tr("Unknown") : name
    }
}

public struct GeoLocation: Sendable, Codable, Hashable, Identifiable {
    public var city: String
    public var country: String
    public var countryCode: String
    public var latitude: Double
    public var longitude: Double
    public var region: String?

    public static let local = GeoLocation(city: "Local", country: "Local network", countryCode: "LAN", latitude: 0, longitude: 0)

    public init(city: String, country: String, countryCode: String, latitude: Double, longitude: Double, region: String? = nil) {
        (self.city, self.country, self.countryCode) = (city, country, countryCode)
        (self.latitude, self.longitude) = (latitude, longitude)
        self.region = region?.isEmpty == false ? region : nil
    }

    public init(country: String, countryCode: String, latitude: Double, longitude: Double) {
        self.init(city: "", country: country, countryCode: countryCode, latitude: latitude, longitude: longitude)
    }

    public var id: String { [countryCode, region ?? "", city].joined(separator: "/") }
    public var isLocal: Bool { countryCode == GeoLocation.local.countryCode }
    public var hasCity: Bool { !isLocal && !city.isEmpty }
    public var countryTitle: String { isLocal ? tr("Local network") : CountryCatalog.title(of: countryCode, stored: country) }

    public var shortName: String { named { "\($0), \(countryCode)" } }
    public var longName: String { named { "\($0), \(countryTitle)" } }

    public var placeName: String {
        if isLocal { return tr("Local network") }
        var parts: [String] = []
        for part in [city, region ?? "", country] where !part.isEmpty && parts.last != part { parts.append(part) }
        if let last = parts.last, last == country { parts[parts.count - 1] = countryTitle }
        return parts.joined(separator: ", ")
    }

    public var hasCoordinates: Bool {
        !isLocal && latitude.isFinite && longitude.isFinite && (latitude, longitude) != (0, 0)
    }

    private func named(withCity: (String) -> String) -> String {
        if isLocal { return tr("Local network") }
        return city.isEmpty ? countryTitle : withCity(city)
    }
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
        (self.host, self.ip, self.port, self.transport, self.geo) = (host.map(DomainName.normalize), ip, port, transport, geo)
        (self.onLocalSubnet, self.onLink, self.onBroadcast, self.localPort) = (onLocalSubnet, onLink, onBroadcast, localPort)
    }

    public func servicePort(_ direction: TrafficDirection) -> UInt16 { direction == .incoming ? localPort ?? port : port }

    public var displayHost: String { host ?? ip }

    public static let unknownAddress = "::"
    public var isAddressUnknown: Bool { ip == Self.unknownAddress || ip == "0.0.0.0" }
    public var serverTitle: String { host ?? (isAddressUnknown ? tr("an unknown server") : ip) }
    public var ruleServer: ServerMatcher? {
        if let host { return .host(host) }
        return isAddressUnknown ? nil : CIDR(ip).map { .cidr($0) }
    }
    public var subnet: CIDR? {
        guard let address = IPAddress(ip), address.isLocal, !address.isLoopback else { return nil }
        return CIDR("\(address)/\(address.isIPv4 ? 24 : 64)")
    }
    public var portAndProtocol: String { [String(port), transport.title].joined(separator: " ") }
}
