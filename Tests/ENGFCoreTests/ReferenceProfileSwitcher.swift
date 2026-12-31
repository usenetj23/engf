import Foundation
@testable import ENGFCore

extension Profile {
    func formerlyMatches(_ network: NetworkContext, networks: Set<NetworkSignature> = []) -> Bool {
        guard autoSwitch else { return false }
        if network.isExpensive, activatesOnHotspot == true { return true }
        if network.isVPNConnected, activatesWithVPN == true { return true }
        if !networks.isEmpty {
            return !network.signatures.isEmpty && network.unresolvedSubnets.isEmpty && network.signatures.isSubset(of: networks)
        }
        return network.ssid.map(wifiNetworks.contains) == true || (activatesOnEthernet && network.isEthernet)
    }
}

enum ReferenceProfileSwitcher {
    static func overDataLimit(_ profiles: [Profile], used: UInt64) -> Profile? {
        let reached = profiles.filter { $0.dailyDataLimit.map { used >= $0 } == true }.sorted { $0.sortOrder < $1.sortOrder }
        guard let highest = reached.compactMap(\.dailyDataLimit).max() else { return nil }
        return reached.first { $0.dailyDataLimit == highest }
    }

    static func select(from profiles: [Profile], for network: NetworkContext,
                              networks: [UUID: Set<NetworkSignature>] = [:]) -> Profile? {
        let ordered = profiles.sorted { $0.sortOrder < $1.sortOrder }
        if network.isVPNConnected,
           let vpn = ordered.first(where: { $0.activatesWithVPN == true && (networks[$0.id] ?? []).isEmpty && $0.formerlyMatches(network, networks: networks[$0.id] ?? []) }) {
            return vpn
        }
        return ordered.first { !$0.isFallback && $0.formerlyMatches(network, networks: networks[$0.id] ?? []) }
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

    static func isUnknown(_ network: NetworkContext, profiles: [Profile], networks: [UUID: Set<NetworkSignature>]) -> Bool {
        guard !network.signatures.isEmpty, network.unresolvedSubnets.isEmpty else { return false }
        let bound = networks.values.reduce(into: Set<NetworkSignature>()) { $0.formUnion($1) }
        guard !network.signatures.isSubset(of: bound) else { return false }
        guard let chosen = select(from: profiles, for: network, networks: networks) else { return true }
        return chosen.isFallback
    }

    static func here(from usable: [Profile], for network: NetworkContext, networks: [UUID: Set<NetworkSignature>], active: UUID?, scheduled: UUID?) -> Profile? {
        if let scheduled = scheduled.flatMap({ id in usable.first { $0.id == id } }) { return scheduled }
        let selected = select(from: usable, for: network, networks: networks)
        if network.isVPNConnected, selected?.activatesWithVPN == true { return selected }
        if let active = usable.first(where: { $0.id == active }), active.formerlyMatches(network, networks: networks[active.id] ?? []),
           !active.isFallback || selected?.isFallback != false {
            return active
        }
        return selected
    }

    static func afterChange(from usable: [Profile], for context: NetworkContext, networks: [UUID: Set<NetworkSignature>], leavingVPN: Bool,
                            beforeVPN: UUID?, isSamePlace: Bool) -> Profile? {
        let selected = select(from: usable, for: context, networks: networks)
        let before = beforeVPN.flatMap { id in
            usable.first { $0.id == id && $0.activatesWithVPN != true && (isSamePlace || $0.formerlyMatches(context, networks: networks[$0.id] ?? [])) }
        }
        return leavingVPN && (selected == nil || selected?.isFallback == true) ? before ?? selected : selected
    }
}

extension DNSUpstreamHealth {
    static func formerlyAssess(_ records: [DNSQueryRecord], primary: String, backups: Set<String>, since: Date) -> DNSUpstreamHealth {
        let relevant = records.filter { record in
            guard record.time >= since, let resolver = record.resolver else { return false }
            return (record.result == .answered || record.result == .failed) && (resolver == primary || backups.contains(resolver))
        }
        guard let lastAnswer = relevant.last(where: { $0.result == .answered }) else {
            return relevant.count >= 3 ? .noneAnswers(failing: primary) : .healthy
        }
        guard let resolver = lastAnswer.resolver, backups.contains(resolver) else { return .healthy }
        return .usingBackup(failing: primary, backup: resolver)
    }
}
