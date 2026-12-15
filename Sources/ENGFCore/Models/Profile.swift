import Foundation

public enum OperatingMode: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case alert, silentAllow, silentDeny

    public var id: String { rawValue }
    public var title: String {
        switch self { case .alert: "Alert"; case .silentAllow: "Silent Allow"; case .silentDeny: "Silent Deny" }
    }
    public var longTitle: String { self == .alert ? "Alert Mode" : title }
    public var summary: String {
        switch self {
        case .alert: "Ask me about connections that don’t match a rule. Existing rules always apply first."
        case .silentAllow: "Allow unknown connections silently and log them. Review them later in Network Monitor."
        case .silentDeny: "Deny unknown connections silently and log them. Only connections with an Allow rule go through."
        }
    }
    public var defaultAction: RuleAction {
        switch self { case .alert: .ask; case .silentAllow: .allow; case .silentDeny: .deny }
    }
    public var symbolName: String {
        switch self { case .alert: "bell.badge"; case .silentAllow: "checkmark.circle"; case .silentDeny: "xmark.circle" }
    }
}

public enum IncomingDefault: String, Sendable, Codable, CaseIterable, Hashable {
    case allow, deny
    public var title: String { self == .allow ? "Allow" : "Deny" }
    public var action: RuleAction { self == .allow ? .allow : .deny }
}

public struct NetworkSignature: Sendable, Hashable, Codable {
    public let subnet: CIDR
    public let gatewayMAC: String

    public init?(subnet: CIDR, gatewayMAC: String) {
        guard subnet.network.isIPv4, let mac = OuiPrefix.canonicalMAC(gatewayMAC) else { return nil }
        self.subnet = subnet; self.gatewayMAC = mac
    }

    public var title: String { "\(subnet), router \(gatewayMAC.replacingOccurrences(of: ":", with: "").prefix(4))" }

    private enum CodingKeys: String, CodingKey { case subnet, gatewayMAC }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let subnet = try c.decode(CIDR.self, forKey: .subnet), mac = try c.decode(String.self, forKey: .gatewayMAC)
        guard let value = NetworkSignature(subnet: subnet, gatewayMAC: mac) else {
            throw DecodingError.dataCorruptedError(forKey: .gatewayMAC, in: c, debugDescription: "Not an IPv4 subnet and a MAC address")
        }
        self = value
    }
}

public struct NetworkContext: Sendable, Hashable, Codable {
    public var ssid: String?
    public var isEthernet: Bool
    public var isExpensive: Bool
    public var isTunneled: Bool = false
    public var isVPNServiceConnected: Bool = false
    public var isVPNConnected: Bool { isTunneled || isVPNServiceConnected }
    public var activeKinds: Set<NetworkInterface.Kind> = []
    public var signatures: Set<NetworkSignature>
    public var subnets: Set<CIDR>
    public var interfaces: [NetworkInterface] = []
    public var pathKey: String = ""
    public var fingerprint: String = ""
    public init(ssid: String? = nil, isEthernet: Bool = false, signatures: Set<NetworkSignature> = [], subnets: Set<CIDR> = [],
                isExpensive: Bool = false) {
        self.isExpensive = isExpensive
        self.ssid = ssid; self.isEthernet = isEthernet; self.signatures = signatures; self.subnets = subnets
    }

    public var allSubnets: Set<CIDR> { subnets.union(signatures.map(\.subnet)) }
    public var unresolvedSubnets: Set<CIDR> { allSubnets.subtracting(signatures.map(\.subnet)) }

    public func isSamePlace(as other: NetworkContext) -> Bool {
        ssid == other.ssid && isEthernet == other.isEthernet && allSubnets == other.allSubnets
    }
}

public struct Profile: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var symbolName: String
    public var mode: OperatingMode
    public var incomingDefault: IncomingDefault
    public var wifiNetworks: [String]
    public var activatesOnEthernet: Bool
    public var activatesOnHotspot: Bool?
    public var activatesWithoutVPN: Bool?
    public var activatesWithVPN: Bool?
    public var isFallback: Bool
    public var autoSwitch: Bool
    public var enabledGroupIDs: Set<UUID>
    public var enabledBlocklistIDs: Set<UUID>
    public var sortOrder: Int
    public var scheduleID: UUID?
    public var isSchedulePaused: Bool?
    public var machineID: String?
    public var trustsLocalNetwork: Bool?
    public var dnsDomainResolvers: [String]?

    public init(id: UUID = UUID(), name: String, symbolName: String = "person.crop.circle", mode: OperatingMode = .alert,
                incomingDefault: IncomingDefault = .allow, wifiNetworks: [String] = [],
                activatesOnEthernet: Bool = false, isFallback: Bool = false, autoSwitch: Bool = true,
                enabledGroupIDs: Set<UUID> = [], enabledBlocklistIDs: Set<UUID> = [], sortOrder: Int = 0, machineID: String? = nil) {
        self.machineID = machineID
        self.id = id; self.name = name; self.symbolName = symbolName; self.mode = mode
        self.incomingDefault = incomingDefault; self.wifiNetworks = wifiNetworks
        self.activatesOnEthernet = activatesOnEthernet; self.isFallback = isFallback; self.autoSwitch = autoSwitch
        self.enabledGroupIDs = enabledGroupIDs; self.enabledBlocklistIDs = enabledBlocklistIDs; self.sortOrder = sortOrder
    }

    public func subtitle(boundNetworks: Int = 0) -> String {
        var parts: [String] = []
        let isBound = boundNetworks > 0
        if autoSwitch, isBound { parts.append(boundNetworks == 1 ? "1 known network" : "\(boundNetworks) known networks") }
        if autoSwitch, !isBound, !wifiNetworks.isEmpty { parts.append("Wi-Fi " + wifiNetworks.map { "“\($0)”" }.joined(separator: ", ")) }
        if autoSwitch, !isBound, activatesOnEthernet { parts.append("Ethernet") }
        if autoSwitch, activatesOnHotspot == true { parts.append("Hotspot") }
        if autoSwitch, activatesWithoutVPN == true { parts.append("Without VPN") }
        if autoSwitch, activatesWithVPN == true { parts.append("With VPN") }
        if isFallback { parts.insert("Fallback for unknown networks", at: 0) }
        if parts.isEmpty { parts.append("Manual only") }
        if mode != .alert && !isFallback { parts.append(mode.title) }
        return parts.joined(separator: ", ")
    }

    public func matches(_ network: NetworkContext, networks: Set<NetworkSignature> = []) -> Bool {
        guard autoSwitch else { return false }
        if network.isExpensive, activatesOnHotspot == true { return true }
        if network.isVPNConnected, activatesWithVPN == true { return true }
        if !networks.isEmpty {
            return !network.signatures.isEmpty && network.unresolvedSubnets.isEmpty && network.signatures.isSubset(of: networks)
        }
        if let ssid = network.ssid, wifiNetworks.contains(ssid) { return true }
        return network.isEthernet && activatesOnEthernet
    }
}

public enum ProfileSwitcher {
    public static func select(from profiles: [Profile], for network: NetworkContext,
                              networks: [UUID: Set<NetworkSignature>] = [:]) -> Profile? {
        let ordered = profiles.sorted { $0.sortOrder < $1.sortOrder }
        if network.isVPNConnected,
           let vpn = ordered.first(where: { $0.activatesWithVPN == true && (networks[$0.id] ?? []).isEmpty && $0.matches(network, networks: networks[$0.id] ?? []) }) {
            return vpn
        }
        return ordered.first { !$0.isFallback && $0.matches(network, networks: networks[$0.id] ?? []) }
            ?? firstOfSeveralKnown(ordered, network, networks)
            ?? ordered.first { $0.isFallback }
    }

    private static func firstOfSeveralKnown(_ ordered: [Profile], _ network: NetworkContext,
                                            _ networks: [UUID: Set<NetworkSignature>]) -> Profile? {
        guard network.signatures.count > 1, network.unresolvedSubnets.isEmpty else { return nil }
        let usable = ordered.filter { $0.autoSwitch && !(networks[$0.id] ?? []).isEmpty }
        let bound = usable.reduce(into: Set<NetworkSignature>()) { $0.formUnion(networks[$1.id] ?? []) }
        guard network.signatures.isSubset(of: bound) else { return nil }
        return usable.first { !(networks[$0.id] ?? []).isDisjoint(with: network.signatures) }
    }

    public static func isUnknown(_ network: NetworkContext, profiles: [Profile], networks: [UUID: Set<NetworkSignature>]) -> Bool {
        guard !network.signatures.isEmpty, network.unresolvedSubnets.isEmpty else { return false }
        let bound = networks.values.reduce(into: Set<NetworkSignature>()) { $0.formUnion($1) }
        guard !network.signatures.isSubset(of: bound) else { return false }
        guard let chosen = select(from: profiles, for: network, networks: networks) else { return true }
        return chosen.isFallback
    }
}
