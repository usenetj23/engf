import Foundation
import Network
import SystemConfiguration

public enum VPNState {
    public static func carriesTraffic(_ path: NWPath) -> Bool {
        guard path.status == .satisfied, let first = path.availableInterfaces.first else { return false }
        return isTunnel(name: first.name, type: first.type)
    }

    static func isTunnel(name: String, type: NWInterface.InterfaceType) -> Bool {
        type == .other && ["utun", "ipsec", "ppp", "tun", "tap"].contains { name.hasPrefix($0) }
    }

    public static func isServiceConnected() -> Bool {
        !services().connected.isEmpty
    }

    private static let setupPrefix = "Setup:/Network/Service/"
    private static let statePrefix = "State:/Network/Service/"

    public static func services() -> VPNServices {
        let pattern = "Setup:/Network/Service/[^/]+/Interface" as CFString
        guard let keys = SCDynamicStoreCopyKeyList(nil, pattern) as? [String] else { return VPNServices() }
        let ids = keys.compactMap(serviceID(ofInterfaceKey:))
        let wanted = keys + ids.flatMap { ["\(setupPrefix)\($0)", "\(statePrefix)\($0)/IPv4", "\(statePrefix)\($0)/IPv6"] }
        let values = SCDynamicStoreCopyMultiple(nil, wanted as CFArray, nil) as? [String: Any] ?? [:]
        return connectedServices(keys: keys, values: values.compactMapValues { $0 as? [String: Any] })
    }

    public static func connectedServices(keys: [String], values: [String: [String: Any]]) -> VPNServices {
        var found: [VPNService] = []
        for key in keys {
            guard let id = serviceID(ofInterfaceKey: key), VPNServices.isValidID(id), let setup = values[key],
                  isVPNService(type: setup["Type"] as? String, subType: setup["SubType"] as? String) else { continue }
            let name = (values["\(setupPrefix)\(id)"]?["UserDefinedName"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "VPN"
            let tunnel = ["IPv4", "IPv6"].lazy.compactMap { values["\(statePrefix)\(id)/\($0)"]?["InterfaceName"] as? String }
                .first(where: isInterfaceName)
            found.append(VPNService(id: id, name: name, interface: tunnel))
        }
        return VPNServices(found)
    }

    private static func serviceID(ofInterfaceKey key: String) -> String? {
        guard key.hasPrefix(setupPrefix), key.hasSuffix("/Interface") else { return nil }
        let id = key.dropFirst(setupPrefix.count).dropLast("/Interface".count)
        return id.isEmpty || id.contains("/") ? nil : String(id)
    }

    static func isInterfaceName(_ name: String) -> Bool {
        !name.isEmpty && name.count <= 15 && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
    }

    static func isVPNService(type: String?, subType: String?) -> Bool {
        switch type {
        case "IPSec", "VPN": true
        case "PPP": subType == "L2TP" || subType == "PPTP"
        default: false
        }
    }
}

public struct VPNService: Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var interface: String?

    public init(id: String, name: String, interface: String?) {
        self.id = id; self.name = name; self.interface = interface
    }
}

public struct VPNTunnel: Sendable, Hashable {
    public var serviceID: String
    public var interface: String

    public init(serviceID: String, interface: String) {
        self.serviceID = serviceID; self.interface = interface
    }
}

public struct VPNServices: Sendable, Hashable {
    public private(set) var services: [VPNService]

    public init(_ services: [VPNService] = []) {
        self.services = services.sorted { ($0.name, $0.id) < ($1.name, $1.id) }
    }

    public var connected: [VPNService] { services.filter { $0.interface != nil } }

    public func interface(of serviceID: String) -> String? {
        services.first { $0.id == serviceID }?.interface
    }

    public func tunnel(for serviceID: String?, among available: Set<String>) -> VPNTunnel? {
        let candidates = serviceID.map { id in services.filter { $0.id == id } } ?? services
        return candidates.lazy.compactMap { service in
            service.interface.flatMap { available.contains($0) ? VPNTunnel(serviceID: service.id, interface: $0) : nil }
        }.first
    }

    public static func isValidID(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 64 && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
    }
}

public struct VPNRouting: Sendable, Hashable {
    public var services: VPNServices
    public var clients: [VPNServer]
    public var providers: Set<String>

    public init(services: VPNServices, clients: [VPNServer], providers: Set<String> = []) {
        self.services = services; self.clients = clients; self.providers = providers
    }
}

public struct VPNTrust: Sendable {
    public static let delay: TimeInterval = 5

    public private(set) var isTrusted = false
    private var upSince: Date?

    public init() {}

    public mutating func observe(_ carries: Bool, at now: Date) -> Bool {
        guard carries else {
            upSince = nil
            defer { isTrusted = false }
            return isTrusted
        }
        if upSince == nil { upSince = now }
        return settle(at: now)
    }

    public mutating func settle(at now: Date) -> Bool {
        guard !isTrusted, let upSince, now.timeIntervalSince(upSince) >= Self.delay else { return false }
        isTrusted = true
        return true
    }
}
