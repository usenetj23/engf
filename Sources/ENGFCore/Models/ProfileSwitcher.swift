import ENGFRust
import Foundation

public enum ProfileSwitcher {
    public static func overDataLimit(_ profiles: [Profile], used: UInt64) -> Profile? {
        ProfileQuestion(profiles, NetworkContext(), [:]).profile(4) { $0.number(used) }
    }

    public static func select(from profiles: [Profile], for network: NetworkContext, networks: [UUID: Set<NetworkSignature>] = [:]) -> Profile? {
        ProfileQuestion(profiles, network, networks).profile(0)
    }

    public static func here(from profiles: [Profile], for network: NetworkContext, networks: [UUID: Set<NetworkSignature>], active: UUID?, scheduled: UUID?) -> Profile? {
        let question = ProfileQuestion(profiles, network, networks)
        return question.profile(1) { question.standing(&$0, active: active, scheduled: scheduled) }
    }

    public static func afterChange(from profiles: [Profile], for network: NetworkContext, networks: [UUID: Set<NetworkSignature>], leavingVPN: Bool,
                                   beforeVPN: UUID?, isSamePlace: Bool) -> Profile? {
        let question = ProfileQuestion(profiles, network, networks)
        return question.profile(2) { question.standing(&$0, beforeVPN: beforeVPN, isSamePlace: isSamePlace, leavingVPN: leavingVPN) }
    }

    public static func isUnknown(_ network: NetworkContext, profiles: [Profile], networks: [UUID: Set<NetworkSignature>]) -> Bool {
        let question = ProfileQuestion(profiles, network, networks)
        return question.place(3) { wire in question.write(networks.values.reduce(into: []) { $0.formUnion($1) }, to: &wire) } != nil
    }
}

extension Profile {
    public func matches(_ network: NetworkContext, networks: Set<NetworkSignature> = []) -> Bool {
        ProfileQuestion([self], network, [id: networks]).place(5) { $0.number(UInt32(0)) } != nil
    }
}

private struct ProfileQuestion {
    private static let elsewhere = UInt32.max
    private let profiles: [Profile]
    private let numbers: [NetworkSignature: UInt32]
    private let start: RuleWire

    init(_ profiles: [Profile], _ network: NetworkContext, _ networks: [UUID: Set<NetworkSignature>]) {
        let numbers = Dictionary(uniqueKeysWithValues: network.signatures.enumerated().map { ($1, UInt32($0)) })
        var wire = RuleWire()
        for flag in [network.isExpensive, network.isVPNConnected, network.isEthernet, !network.unresolvedSubnets.isEmpty] { wire.flag(flag) }
        Self.write(network.signatures, numbers, to: &wire)
        wire.list(profiles) { wire, profile in
            wire.number(Int64(profile.sortOrder))
            let isNamed = network.ssid.map(profile.wifiNetworks.contains) == true
            for flag in [profile.autoSwitch, profile.isFallback, profile.activatesOnHotspot == true, profile.activatesWithVPN == true,
                         profile.activatesOnEthernet, isNamed] { wire.flag(flag) }
            Self.write(networks[profile.id] ?? [], numbers, to: &wire)
            wire.number(profile.dailyDataLimit ?? 0)
        }
        (self.profiles, self.numbers, start) = (profiles, numbers, wire)
    }

    func write(_ networks: Set<NetworkSignature>, to wire: inout RuleWire) { Self.write(networks, numbers, to: &wire) }

    private static func write(_ networks: Set<NetworkSignature>, _ numbers: [NetworkSignature: UInt32], to wire: inout RuleWire) {
        wire.list(networks) { $0.number(numbers[$1] ?? elsewhere) }
    }

    func standing(_ wire: inout RuleWire, active: UUID? = nil, scheduled: UUID? = nil, beforeVPN: UUID? = nil, isSamePlace: Bool = false, leavingVPN: Bool = false) {
        for id in [active, scheduled, beforeVPN] {
            wire.optional(id.flatMap { id in profiles.firstIndex { $0.id == id } }) { $0.number(UInt32($1)) }
        }
        wire.flag(isSamePlace)
        wire.flag(leavingVPN)
    }

    func place(_ question: UInt8, _ write: (inout RuleWire) -> Void = { _ in }) -> Int? {
        var wire = start
        wire.byte(question)
        write(&wire)
        let place = engf_profile_choice(wire.bytes, wire.bytes.count)
        return place == .max ? nil : Int(place)
    }

    func profile(_ question: UInt8, _ write: (inout RuleWire) -> Void = { _ in }) -> Profile? {
        place(question, write).flatMap { profiles.indices.contains($0) ? profiles[$0] : nil }
    }
}
