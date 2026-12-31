import Foundation
import ENGFCore
import SystemConfiguration
import os

extension AppModel {
    static let signatureRetryDelays: [Double] = [2, 6, 15]
    static let signatureDebounceMilliseconds = 400

    public func networks(of profileID: UUID) -> Set<NetworkSignature> { profileNetworks[profileID] ?? [] }

    public func profile(boundTo signature: NetworkSignature) -> Profile? {
        guard let id = profileNetworks.first(where: { $0.value.contains(signature) })?.key else { return nil }
        return profiles.first { $0.id == id }
    }

    @discardableResult
    public func bindCurrentNetwork(to profileID: UUID) -> Bool {
        bindNetworks(network.signatures, to: profileID)
    }

    @discardableResult
    public func bindNetworks(_ signatures: Set<NetworkSignature>, to profileID: UUID) -> Bool {
        guard canBindCurrentNetwork(to: profileID), !signatures.isEmpty, signatures.isSubset(of: network.signatures),
              permitsChange(by: .user) else { return false }
        for id in profileNetworks.keys { profileNetworks[id]?.subtract(signatures) }
        profileNetworks[profileID, default: []].formUnion(signatures)
        profileNetworks = profileNetworks.filter { id, networks in !networks.isEmpty && profiles.contains { $0.id == id } }
        persistProfileNetworks()
        if var profile = profiles.first(where: { $0.id == profileID }), profile.activatesOnEthernet {
            profile.activatesOnEthernet = false
            updateProfile(profile, by: .app)
        }
        offerStricterFallbackIfNeeded()
        reselectProfileForNetwork(edited: profileID)
        return true
    }

    public func canBindCurrentNetwork(to profileID: UUID) -> Bool {
        guard let profile = profiles.first(where: { $0.id == profileID }), !profile.isFallback else { return false }
        return !signatureLookupPending && !network.signatures.isEmpty && network.unresolvedSubnets.isEmpty
    }

    public var fallbackIsLax: Bool {
        guard let fallback = profiles.first(where: \.isFallback) else { return false }
        return fallback.incomingDefault == .allow || (fallback.trustsLocalNetwork ?? settings.allowIncomingFromLocalNetwork)
    }

    private func offerStricterFallbackIfNeeded() {
        guard fallbackIsLax, !networkFallbackOfferPending, !networkFallbackOfferAnswered else { return }
        Task { [weak self] in
            guard let self, (try? await self.store.setting(StoreKey.networkFallbackOffered)) == nil else { return }
            self.networkFallbackOfferPending = true
        }
    }

    public func answerFallbackOffer(makeStricter: Bool) {
        networkFallbackOfferPending = false
        networkFallbackOfferAnswered = true
        persist(.setting(StoreKey.networkFallbackOffered, "1"))
        guard makeStricter, var fallback = profiles.first(where: \.isFallback) else { return }
        fallback.trustsLocalNetwork = false
        fallback.incomingDefault = .deny
        updateProfile(fallback)
    }

    public func unbind(_ signature: NetworkSignature, from profileID: UUID) {
        guard profileNetworks[profileID]?.contains(signature) == true, permitsChange(by: .user),
              profileNetworks[profileID]?.remove(signature) != nil else { return }
        if profileNetworks[profileID]?.isEmpty == true { profileNetworks[profileID] = nil }
        persistProfileNetworks()
        reselectProfileForNetwork(edited: profileID)
    }

    func persistProfileNetworks() {
        guard let data = try? JSONEncoder().encode(profileNetworks), let json = String(data: data, encoding: .utf8) else { return }
        persist(.setting(StoreKey.profileNetworks, json))
        if !routeNetworks.isEmpty || rules.contains(where: { if case .profileNetwork? = $0.routeVia { true } else { false } }) {
            pushConfiguration()
        }
    }

    var routeNetworks: [UUID: Set<NetworkSignature>] {
        let named = Set(rules.compactMap { rule -> UUID? in
            guard rule.isEnabled, case .profileNetwork(let id)? = rule.routeVia else { return nil }
            return id
        })
        return profileNetworks.filter { named.contains($0.key) }
    }

    func watcherReported(_ context: NetworkContext) {
        signatureLookupPending = true
        signatureGeneration += 1
        let generation = signatureGeneration
        signatureRetry?.cancel()
        signatureRetry = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(Self.signatureDebounceMilliseconds))
            guard !Task.isCancelled else { return }
            self?.resolveSignatures(for: context, generation: generation, attempt: 0)
        }
    }

    private func resolveSignatures(for context: NetworkContext, generation: Int, attempt: Int) {
        let resolver = networkInterfaces
        Task { [weak self] in
            let looked = await Task.detached(priority: .utility) {
                let subnets = resolver.linkSubnets(refreshing: true)
                let routers = NetworkFingerprint.currentRouters()
                return (subnets: Set(subnets.map(\.subnet)), found: Self.collectSignatures(subnets: subnets, routers: routers),
                        fingerprint: NetworkFingerprint.make(routers: routers), vpn: VPNState.services())
            }.value
            guard let self, generation == self.signatureGeneration else { return }
            var reported = context
            reported.signatures = looked.found.signatures
            reported.subnets = looked.subnets
            reported.fingerprint = looked.fingerprint
            reported.isVPNServiceConnected = !looked.vpn.connected.isEmpty
            if self.vpnServices != looked.vpn.services { self.vpnServices = looked.vpn.services }
            self.networkChanged(reported)
            self.signatureLookupPending = false
            guard looked.found.isIncomplete, attempt < Self.signatureRetryDelays.count else { return }
            let delay = Self.signatureRetryDelays[attempt]
            self.signatureRetry = Task { [weak self] in
                try? await Task.sleep(for: .seconds(delay))
                guard !Task.isCancelled else { return }
                self?.resolveSignatures(for: context, generation: generation, attempt: attempt + 1)
            }
        }
    }

    nonisolated static func collectSignatures(subnets: [(name: String, subnet: CIDR)],
                                              routers: [NetworkSignatures.Router]? = nil) -> (signatures: Set<NetworkSignature>, isIncomplete: Bool) {
        guard !subnets.isEmpty else { return ([], false) }
        let routers = routers ?? systemRouters()
        let built = NetworkSignatures.build(subnets: subnets, routers: routers)
        Logger(subsystem: "io.github.usenetj23.engf.app", category: "networks")
            .info("Network lookup: \(subnets.count) subnets, \(routers.count) routers, \(built.signatures.count) identified, incomplete \(built.isIncomplete)")
        return built
    }

    nonisolated private static func systemRouters() -> [NetworkSignatures.Router] {
        services("IPv4").compactMap(NetworkSignatures.router(fromService:))
    }

    nonisolated static func ipv6Routers(at now: Date) -> [LanDevice] {
        services("IPv6").compactMap { service in
            guard let router = service["Router"] as? String, IPAddress(router) != nil else { return nil }
            return LanDevice(ip: router, interface: service["InterfaceName"] as? String, hostname: stored("Default gateway"),
                             source: .gateway, firstSeen: now)
        }
    }

    nonisolated static func isNeighbourTableHidden(_ discovered: [LanDevice]) -> Bool {
        !discovered.contains { $0.source == .arp && $0.mac != nil && !$0.isPermanent }
            && systemRouters().contains { $0.mac != nil }
    }

    nonisolated private static func services(_ family: String) -> [[String: Any]] {
        guard let store = SCDynamicStoreCreate(nil, "eNGF" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/\(family)" as CFString) as? [String]
        else { return [] }
        return keys.compactMap { SCDynamicStoreCopyValue(store, $0 as CFString) as? [String: Any] }
    }

    func noteRouterMismatch(_ context: NetworkContext, now: Date = Date()) {
        guard let ssid = context.ssid, !context.signatures.isEmpty, context.unresolvedSubnets.isEmpty else { return }
        for profile in profiles where profile.autoSwitch && profile.wifiNetworks.contains(ssid) && isHere(profile.machineID) {
            let bound = networks(of: profile.id)
            guard !bound.isEmpty, !profile.matches(context, networks: bound) else { continue }
            let key = "\(ssid)|\(context.allSubnets.map(\.description).sorted().joined(separator: ","))"
            guard routerMismatchRaised.insert(key).inserted else { continue }
            raiseSticky(SecurityAlert(kind: .wifiTwin, severity: .warning,
                                      message: stored("\"\(ssid)\" is a network of the profile \"\(profile.name)\", but its router is not one that profile knows. The profile was not switched on."),
                                      entity: "\(ssid) (router)", appNames: [], occurredAt: now))
        }
    }
}

extension Profile {
    struct Switching: Equatable {
        var autoSwitch: Bool, isFallback: Bool, sortOrder: Int, wifiNetworks: [String], activatesOnEthernet: Bool
        var activatesOnHotspot: Bool?, activatesWithVPN: Bool?, machineID: String?
    }

    var switching: Switching {
        Switching(autoSwitch: autoSwitch, isFallback: isFallback, sortOrder: sortOrder, wifiNetworks: wifiNetworks,
                  activatesOnEthernet: activatesOnEthernet, activatesOnHotspot: activatesOnHotspot,
                  activatesWithVPN: activatesWithVPN, machineID: machineID)
    }
}
