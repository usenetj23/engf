import Foundation
import SystemConfiguration

public struct VPNServer: Sendable, Hashable {
    public var name: String
    public var server: String
    public var ports: [UInt16]

    public init(name: String, server: String, ports: [UInt16]) {
        self.name = name; self.server = server; self.ports = ports
    }

    public var matcher: ServerMatcher? {
        if let address = CIDR(server) { return .cidr(address) }
        let host = DomainName.normalize(server)
        return host.contains(".") && !host.contains(" ") && !host.contains("/") ? .host(host) : nil
    }

    static let l2tpPorts: [UInt16] = [500, 4500, 1701]
    static let ipsecPorts: [UInt16] = [500, 4500]

    static func make(name: String, type: String, over: String?, remoteAddress: String) -> VPNServer? {
        let address = remoteAddress.trimmingCharacters(in: .whitespaces)
        guard !address.isEmpty else { return nil }
        switch (type, over) {
        case ("PPP", "L2TP"): return VPNServer(name: name, server: address, ports: l2tpPorts)
        case ("IPSec", _): return VPNServer(name: name, server: address, ports: ipsecPorts)
        case ("VPN", "com.wireguard.macos"):
            guard let colon = address.lastIndex(of: ":"), let port = UInt16(address[address.index(after: colon)...]), port > 0 else { return nil }
            let host = address[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return host.isEmpty ? nil : VPNServer(name: name, server: host, ports: [port])
        default: return nil
        }
    }

    public static func providers() -> Set<String> {
        guard let preferences = SCPreferencesCreate(nil, "eNGF" as CFString, nil),
              let services = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService] else { return [] }
        return Set(services.compactMap { service -> String? in
            guard SCNetworkServiceGetEnabled(service), let interface = SCNetworkServiceGetInterface(service),
                  SCNetworkInterfaceGetInterfaceType(interface) as String? == "VPN",
                  let inner = SCNetworkInterfaceGetInterface(interface).flatMap({ SCNetworkInterfaceGetInterfaceType($0) as String? }) else { return nil }
            return isProviderID(inner) ? inner : nil
        })
    }

    static func isProviderID(_ id: String) -> Bool {
        id.count >= 3 && id.count <= 255 && id.contains(".") && !id.hasPrefix(".") && !id.hasSuffix(".")
            && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_") }
    }

    public static func configured() -> [VPNServer] {
        guard let preferences = SCPreferencesCreate(nil, "eNGF" as CFString, nil),
              let services = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService] else { return [] }
        return services.compactMap { service in
            guard SCNetworkServiceGetEnabled(service), let interface = SCNetworkServiceGetInterface(service),
                  let type = SCNetworkInterfaceGetInterfaceType(interface) as String? else { return nil }
            let over = SCNetworkInterfaceGetInterface(interface).flatMap { SCNetworkInterfaceGetInterfaceType($0) as String? }
            let configuration = SCNetworkInterfaceGetConfiguration(interface) as? [String: Any]
            guard let address = (configuration?["CommRemoteAddress"] ?? configuration?["RemoteAddress"]) as? String else { return nil }
            return make(name: SCNetworkServiceGetName(service) as String? ?? "VPN", type: type, over: over, remoteAddress: address)
        }
    }
}
