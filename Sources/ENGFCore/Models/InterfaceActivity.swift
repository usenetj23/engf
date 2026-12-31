import Foundation
import Network

public enum InterfaceActivity: Sendable, Hashable, Codable {
    case active(NetworkInterface.Kind)
    case inactive(NetworkInterface.Kind)

    public static let kinds: [NetworkInterface.Kind] = [.wifi, .ethernet, .vpn]

    public func matches(_ activeKinds: Set<NetworkInterface.Kind>?) -> Bool {
        guard let activeKinds else { return false }
        switch self {
        case .active(let kind): return activeKinds.contains(kind)
        case .inactive(let kind): return !activeKinds.contains(kind)
        }
    }

    public var phrase: String { shown(storedPhrase) }

    var storedPhrase: String {
        switch self {
        case .active(let kind): stored("while \(Self.storedName(kind)) is active")
        case .inactive(let kind): stored("while \(Self.storedName(kind)) is not active")
        }
    }

    public static func name(_ kind: NetworkInterface.Kind) -> String { shown(storedName(kind)) }

    private static func storedName(_ kind: NetworkInterface.Kind) -> String {
        switch kind {
        case .wifi: "Wi-Fi"
        case .ethernet: "Ethernet"
        case .vpn: stored("a VPN")
        case .loopback: stored("loopback")
        case .other: stored("another interface")
        }
    }

    private enum CodingKeys: String, CodingKey { case state, kind }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let raw = try c.decode(String.self, forKey: .kind)
        guard let kind = NetworkInterface.Kind(rawValue: raw) else {
            throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown interface kind")
        }
        switch try c.decode(String.self, forKey: .state) {
        case "active": self = .active(kind)
        case "inactive": self = .inactive(kind)
        case let other: throw DecodingError.dataCorruptedError(forKey: .state, in: c, debugDescription: "Unknown state \(other)")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .active(let kind): try c.encode("active", forKey: .state); try c.encode(kind.rawValue, forKey: .kind)
        case .inactive(let kind): try c.encode("inactive", forKey: .state); try c.encode(kind.rawValue, forKey: .kind)
        }
    }
}

public enum ActiveInterfaces {
    public static func interfaces(of path: NWPath) -> [NetworkInterface] {
        guard path.status == .satisfied else { return [] }
        return path.availableInterfaces.compactMap { interface in
            switch interface.type {
            case .wifi: NetworkInterface(name: interface.name, kind: .wifi)
            case .wiredEthernet: NetworkInterface(name: interface.name, kind: .ethernet)
            case .other where VPNState.isTunnel(name: interface.name, type: interface.type):
                NetworkInterface(name: interface.name, kind: .vpn)
            default: nil
            }
        }
    }

    public static func kinds(of path: NWPath) -> Set<NetworkInterface.Kind> {
        guard path.status == .satisfied else { return [] }
        var found: Set<NetworkInterface.Kind> = []
        if path.usesInterfaceType(.wifi) { found.insert(.wifi) }
        if path.usesInterfaceType(.wiredEthernet) { found.insert(.ethernet) }
        if path.availableInterfaces.contains(where: { VPNState.isTunnel(name: $0.name, type: $0.type) }) { found.insert(.vpn) }
        return found
    }
}
