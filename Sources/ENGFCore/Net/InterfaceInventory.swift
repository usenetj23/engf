import Foundation

public struct InterfaceInfo: Sendable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Hashable {
        case wifi, ethernet, iPhoneUSB, bluetoothPAN, thunderboltBridge, bridge, vpn, tunnel
        case awdl, lowLatencyWLAN, loopback, other
    }

    public var name: String
    public var kind: Kind
    public var hardwarePort: String?
    public var serviceName: String?
    public var vpnType: String?
    public var isUp: Bool
    public var isRunning: Bool
    public var ipv4: [String]
    public var ipv6: [String]
    public var router: String?
    public var dnsServers: [String]
    public var macAddress: String?
    public var mtu: Int?
    public var addressInUse: String?
    public var isPrimary: Bool

    public var id: String { name }

    public var title: String {
        switch kind {
        case .wifi: hardwarePort ?? "Wi-Fi"
        case .ethernet: hardwarePort ?? "Ethernet"
        case .iPhoneUSB: hardwarePort ?? "iPhone USB"
        case .bluetoothPAN: hardwarePort ?? "Bluetooth PAN"
        case .thunderboltBridge: hardwarePort ?? tr("Thunderbolt Bridge")
        case .bridge: hardwarePort ?? tr("Bridge")
        case .vpn: serviceName ?? "VPN"
        case .tunnel: tr("Tunnel")
        case .awdl: tr("AirDrop and Continuity (AWDL)")
        case .lowLatencyWLAN: tr("Low latency Wi-Fi (LLW)")
        case .loopback: tr("Loopback")
        case .other: hardwarePort ?? name
        }
    }

    public var vpnTitle: String? {
        guard let vpnType else { return nil }
        return Self.vpnApps[vpnType] ?? vpnType
    }

    static let vpnApps = ["com.wireguard.macos": "WireGuard"]

    public var isActive: Bool { isUp && isRunning && (!ipv4.isEmpty || !ipv6.isEmpty) }

    public init(name: String, kind: Kind, hardwarePort: String? = nil, serviceName: String? = nil, vpnType: String? = nil,
                isUp: Bool = false, isRunning: Bool = false, ipv4: [String] = [], ipv6: [String] = [], router: String? = nil,
                dnsServers: [String] = [], macAddress: String? = nil, addressInUse: String? = nil, mtu: Int? = nil, isPrimary: Bool = false) {
        self.name = name; self.kind = kind; self.hardwarePort = hardwarePort; self.serviceName = serviceName
        self.vpnType = vpnType; self.isUp = isUp; self.isRunning = isRunning; self.ipv4 = ipv4; self.ipv6 = ipv6
        self.router = router; self.dnsServers = dnsServers; self.macAddress = macAddress; self.addressInUse = addressInUse
        self.mtu = mtu; self.isPrimary = isPrimary
    }
}

public enum InterfaceInventory {
    public struct RawInterface: Sendable, Hashable {
        public var name: String
        public var isUp: Bool
        public var isRunning: Bool
        public var isLoopback: Bool
        public var isPointToPoint: Bool
        public var ipv4: [String]
        public var ipv6: [String]
        public var macAddress: String?
        public var mtu: Int?

        public init(name: String, isUp: Bool, isRunning: Bool, isLoopback: Bool = false, isPointToPoint: Bool = false,
                    ipv4: [String] = [], ipv6: [String] = [], macAddress: String? = nil, mtu: Int? = nil) {
            self.name = name; self.isUp = isUp; self.isRunning = isRunning; self.isLoopback = isLoopback
            self.isPointToPoint = isPointToPoint; self.ipv4 = ipv4; self.ipv6 = ipv6; self.macAddress = macAddress; self.mtu = mtu
        }
    }

    public struct Hardware: Sendable, Hashable {
        public var port: String
        public var type: String
        public var macAddress: String?
        public init(port: String, type: String, macAddress: String? = nil) { self.port = port; self.type = type; self.macAddress = macAddress }
    }

    public struct Service: Sendable, Hashable {
        public var interfaceName: String
        public var name: String?
        public var type: String?
        public var subType: String?
        public var router: String?
        public var dnsServers: [String]

        public init(interfaceName: String, name: String? = nil, type: String? = nil, subType: String? = nil,
                    router: String? = nil, dnsServers: [String] = []) {
            self.interfaceName = interfaceName; self.name = name; self.type = type; self.subType = subType
            self.router = router; self.dnsServers = dnsServers
        }
    }

    public static func build(raw: [RawInterface], hardware: [String: Hardware], services: [Service], primary: String?) -> [InterfaceInfo] {
        let byInterface = Dictionary(services.map { ($0.interfaceName, $0) }, uniquingKeysWith: { first, _ in first })
        return raw.map { r in
            let service = byInterface[r.name]
            let port = hardware[r.name]
            return InterfaceInfo(name: r.name, kind: kind(of: r, hardware: port, service: service), hardwarePort: port?.port,
                                 serviceName: service?.name, vpnType: vpnType(service), isUp: r.isUp, isRunning: r.isRunning,
                                 ipv4: r.ipv4, ipv6: r.ipv6, router: service?.router, dnsServers: service?.dnsServers ?? [],
                                 macAddress: port?.macAddress ?? r.macAddress,
                                 addressInUse: port?.macAddress != nil && r.macAddress != port?.macAddress ? r.macAddress : nil,
                                 mtu: r.mtu, isPrimary: r.name == primary)
        }
        .sorted(by: order)
    }

    static func order(_ a: InterfaceInfo, _ b: InterfaceInfo) -> Bool {
        if a.isActive != b.isActive { return a.isActive }
        if a.isPrimary != b.isPrimary { return a.isPrimary }
        return a.name.localizedStandardCompare(b.name) == .orderedAscending
    }

    static func kind(of r: RawInterface, hardware: Hardware?, service: Service?) -> InterfaceInfo.Kind {
        if r.isLoopback || r.name.hasPrefix("lo") { return .loopback }
        if r.name.hasPrefix("awdl") { return .awdl }
        if r.name.hasPrefix("llw") { return .lowLatencyWLAN }
        if let type = service?.type, vpnServiceTypes.contains(type) { return .vpn }
        if ["utun", "ipsec", "ppp", "tun", "tap"].contains(where: r.name.hasPrefix) { return .tunnel }
        switch hardware?.type {
        case "IEEE80211": return .wifi
        case "Bridge": return hardware?.port.localizedCaseInsensitiveContains("Thunderbolt") == true ? .thunderboltBridge : .bridge
        case "Ethernet":
            if hardware?.port.localizedCaseInsensitiveContains("iPhone") == true { return .iPhoneUSB }
            return .ethernet
        case "Bluetooth": return .bluetoothPAN
        default: break
        }
        if r.name.hasPrefix("bridge") { return .bridge }
        return .other
    }

    static let vpnServiceTypes: Set<String> = ["PPP", "IPSec", "IKEv2", "VPN"]

    static func vpnType(_ service: Service?) -> String? {
        guard let service, let type = service.type, vpnServiceTypes.contains(type) else { return nil }
        switch type {
        case "PPP": return service.subType ?? "PPP"
        case "VPN": return service.subType.map { $0.localizedCaseInsensitiveContains("ikev2") ? "IKEv2" : $0 }
        default: return type
        }
    }
}
