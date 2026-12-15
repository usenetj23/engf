import Foundation

public enum NetworkSignatures {
    public struct Router: Sendable, Equatable {
        public let interface: String
        public let address: String
        public let mac: String?

        public init(interface: String, address: String, mac: String?) {
            self.interface = interface
            self.address = address
            self.mac = mac
        }
    }

    public static func router(fromService service: [String: Any]) -> Router? {
        guard let interface = service["InterfaceName"] as? String, let address = service["Router"] as? String else { return nil }
        let isCurrent = service["ARPResolvedIPAddress"] as? String == address
        return Router(interface: interface, address: address,
                      mac: isCurrent ? service["ARPResolvedHardwareAddress"] as? String : nil)
    }

    public static func build(subnets: [(name: String, subnet: CIDR)],
                             routers: [Router]) -> (signatures: Set<NetworkSignature>, isIncomplete: Bool) {
        var found: Set<NetworkSignature> = []
        var incomplete = false
        for (name, subnet) in subnets {
            let local = routers.filter { router in
                guard router.interface == name, let ip = IPAddress(router.address), ip.isIPv4 else { return false }
                return subnet.contains(ip)
            }
            guard !local.isEmpty else { continue }
            if let signature = local.lazy.compactMap({ $0.mac.flatMap { NetworkSignature(subnet: subnet, gatewayMAC: $0) } }).first {
                found.insert(signature)
            } else {
                incomplete = true
            }
        }
        return (found, incomplete)
    }

    public static func byInterface(subnets: [(name: String, subnet: CIDR)], routers: [Router]) -> [String: NetworkSignature] {
        var found: [String: NetworkSignature] = [:]
        for (name, subnet) in subnets where found[name] == nil {
            let signature = routers.lazy.filter { router in
                guard router.interface == name, let ip = IPAddress(router.address), ip.isIPv4 else { return false }
                return subnet.contains(ip)
            }.compactMap { $0.mac.flatMap { NetworkSignature(subnet: subnet, gatewayMAC: $0) } }.first
            if let signature { found[name] = signature }
        }
        return found
    }

    public static func decodeBindings(_ json: String) -> [UUID: Set<NetworkSignature>]? {
        struct Lossy: Decodable {
            let value: NetworkSignature?
            init(from decoder: Decoder) throws { value = try? NetworkSignature(from: decoder) }
        }
        guard let raw = try? JSONDecoder().decode([UUID: [Lossy]].self, from: Data(json.utf8)) else { return nil }
        return raw.mapValues { Set($0.compactMap(\.value)) }.filter { !$0.value.isEmpty }
    }
}
