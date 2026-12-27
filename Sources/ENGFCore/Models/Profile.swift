import Foundation

public enum OperatingMode: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case alert, silentAllow, silentDeny

    public var id: String { rawValue }

    public var defaultAction: RuleAction { [.alert: .ask, .silentAllow: .allow, .silentDeny: .deny][self] ?? .ask }

    public var title: String { words.title }
    public var longTitle: String { self == .alert ? "\(title) Mode" : title }
    public var summary: String { words.summary }
    public var symbolName: String { words.symbol }

    private var words: (title: String, summary: String, symbol: String) {
        switch self {
        case .alert:
            ("Alert", "Ask me about connections that don’t match a rule. Existing rules always apply first.", "bell.badge")
        case .silentAllow:
            ("Silent Allow", "Allow unknown connections silently and log them. Review them later in Network Monitor.", "checkmark.circle")
        case .silentDeny:
            ("Silent Deny", "Deny unknown connections silently and log them. Only connections with an Allow rule go through.", "xmark.circle")
        }
    }
}

public enum IncomingDefault: String, Sendable, Codable, CaseIterable, Hashable {
    case allow, deny

    public var title: String { rawValue.capitalized }
    public var action: RuleAction { self == .deny ? .deny : .allow }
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
        (self.ssid, self.isEthernet, self.isExpensive) = (ssid, isEthernet, isExpensive)
        (self.signatures, self.subnets) = (signatures, subnets)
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
    public var activatesAtDailyBytes: UInt64?
    public var machineID: String?
    public var trustsLocalNetwork: Bool?
    public var dnsDomainResolvers: [String]?

    public init(id: UUID = UUID(), name: String, symbolName: String = "person.crop.circle", mode: OperatingMode = .alert,
                incomingDefault: IncomingDefault = .allow, wifiNetworks: [String] = [],
                activatesOnEthernet: Bool = false, isFallback: Bool = false, autoSwitch: Bool = true,
                enabledGroupIDs: Set<UUID> = [], enabledBlocklistIDs: Set<UUID> = [], sortOrder: Int = 0, machineID: String? = nil) {
        (self.id, self.name, self.symbolName, self.sortOrder, self.machineID) = (id, name, symbolName, sortOrder, machineID)
        (self.mode, self.incomingDefault, self.isFallback, self.autoSwitch) = (mode, incomingDefault, isFallback, autoSwitch)
        (self.wifiNetworks, self.activatesOnEthernet) = (wifiNetworks, activatesOnEthernet)
        (self.enabledGroupIDs, self.enabledBlocklistIDs) = (enabledGroupIDs, enabledBlocklistIDs)
    }

    public func subtitle(boundNetworks: Int = 0) -> String {
        var switches: [String] = []
        if autoSwitch {
            if boundNetworks > 0 {
                switches.append(boundNetworks == 1 ? "1 known network" : "\(boundNetworks) known networks")
            } else {
                if !wifiNetworks.isEmpty { switches.append("Wi-Fi " + wifiNetworks.map { "“\($0)”" }.joined(separator: ", ")) }
                if activatesOnEthernet { switches.append("Ethernet") }
            }
            let kinds = [(activatesOnHotspot, "Hotspot"), (activatesWithoutVPN, "Without VPN"), (activatesWithVPN, "With VPN")]
            switches += kinds.filter { $0.0 == true }.map(\.1)
        }
        if let bytes = dailyDataLimit { switches.append("After \(Formatting.bytes(bytes)) a day") }
        let parts = (isFallback ? ["Fallback for unknown networks"] : []) + switches
        let mode = isFallback || self.mode == .alert ? [] : [self.mode.title]
        return ((parts.isEmpty ? ["Manual only"] : parts) + mode).joined(separator: ", ")
    }

    public var dailyDataLimit: UInt64? { activatesAtDailyBytes.flatMap { $0 > 0 ? $0 : nil } }

    public var loosensProtection: Bool {
        mode == .silentAllow || trustsLocalNetwork == true || (dnsDomainResolvers?.isEmpty == false)
    }

    public func opensMore(than other: Profile) -> [String] {
        let strictness: [OperatingMode] = [.silentAllow, .alert, .silentDeny]
        func rank(_ profile: Profile) -> Int { strictness.firstIndex(of: profile.mode) ?? 0 }
        func trust(_ profile: Profile) -> Int { profile.trustsLocalNetwork.map { $0 ? 2 : 0 } ?? 1 }
        var found: [String] = []
        if rank(self) < rank(other) { found.append("\(mode.longTitle) instead of \(other.mode.longTitle)") }
        if incomingDefault == .allow && other.incomingDefault == .deny { found.append("incoming connections allowed") }
        if trust(self) > trust(other) { found.append("incoming connections from the local network") }
        if !Set(dnsDomainResolvers ?? []).isSubset(of: other.dnsDomainResolvers ?? []) { found.append("other domain resolvers") }
        return found
    }

    public func switchesOnByItself(isBound: Bool) -> Bool {
        let hasNetwork = isBound || !wifiNetworks.isEmpty || activatesOnEthernet || [activatesOnHotspot, activatesWithoutVPN, activatesWithVPN].contains(true)
        return isFallback || (autoSwitch && hasNetwork) || dailyDataLimit != nil || (scheduleID != nil && isSchedulePaused != true)
    }

    public var switchingOnly: Profile {
        var result = Profile(id: id, name: "", wifiNetworks: wifiNetworks, activatesOnEthernet: activatesOnEthernet, isFallback: isFallback,
                             autoSwitch: autoSwitch, sortOrder: sortOrder, machineID: machineID)
        (result.activatesOnHotspot, result.activatesWithoutVPN, result.activatesWithVPN) = (activatesOnHotspot, activatesWithoutVPN, activatesWithVPN)
        (result.scheduleID, result.isSchedulePaused, result.activatesAtDailyBytes) = (scheduleID, isSchedulePaused, activatesAtDailyBytes)
        return result
    }

    public func matches(_ network: NetworkContext, networks: Set<NetworkSignature> = []) -> Bool {
        guard autoSwitch else { return false }
        if network.isExpensive, activatesOnHotspot == true { return true }
        if network.isVPNConnected, activatesWithVPN == true { return true }
        if !networks.isEmpty {
            return !network.signatures.isEmpty && network.unresolvedSubnets.isEmpty && network.signatures.isSubset(of: networks)
        }
        return network.ssid.map(wifiNetworks.contains) == true || (activatesOnEthernet && network.isEthernet)
    }
}

public enum ProfileSwitcher {
    public static func overDataLimit(_ profiles: [Profile], used: UInt64) -> Profile? {
        let reached = profiles.filter { $0.dailyDataLimit.map { used >= $0 } == true }.sorted { $0.sortOrder < $1.sortOrder }
        guard let highest = reached.compactMap(\.dailyDataLimit).max() else { return nil }
        return reached.first { $0.dailyDataLimit == highest }
    }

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
