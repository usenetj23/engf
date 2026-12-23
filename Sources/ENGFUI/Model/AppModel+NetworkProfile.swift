import Foundation
import ENGFCore

extension AppModel {
    public func networkChanged(_ context: NetworkContext) {
        let launching = !networkReported
        let isChange = context.ssid != network.ssid || context.isEthernet != network.isEthernet
            || (!context.isSamePlace(as: network) && networkReported)
            || (context.signatures != network.signatures && !profileNetworks.isEmpty)
            || (context.isExpensive != network.isExpensive && profiles.contains { $0.activatesOnHotspot == true })
            || (context.isVPNConnected != network.isVPNConnected && profiles.contains { $0.activatesWithVPN == true })
        let vpnDropped = network.isVPNConnected && !context.isVPNConnected
        let isNewPlace = !context.isSamePlace(as: network)
        networkReported = true
        let activityChanged = context.activeKinds != network.activeKinds || launching
        if !launching, isNewPlace || context.activeKinds != network.activeKinds || context.isTunneled != network.isTunneled {
            lastNetworkChange = clock()
        }
        network = context
        exitNetworkChanged()
        if activityChanged, rules.contains(where: { $0.condition.whileInterface != nil }) { pushConfiguration() }
        if isNewPlace { Task { await checkDNSBypass() } }
        if isNewPlace, !launching { homeLocator?.refresh() }
        if isNewPlace { networkChangedForSpoofDetection() }
        if settings.switchProfilesAutomatically { noteRouterMismatch(context, now: clock()) }
        if isChange, !launching { askAboutUnknownNetwork(context) }
        guard settings.switchProfilesAutomatically else { return }
        defer { confirmProfileForNetwork() }
        guard launching || isChange else { return }
        let limited = dataLimitProfile(at: clock())
        if !launching, let limited, limited.id == profileApartFromCall { return }
        let usable = profiles.filter(appliesHere)
        let target: Profile?
        if launching {
            if let limited { (dataLimitProfileID, scheduledProfileID) = (limited.id, limited.id) }
            target = profileForThisNetwork(among: usable)
        } else {
            let selected = ProfileSwitcher.select(from: usable, for: context, networks: profileNetworks)
            let samePlace = profileBeforeVPNPlace?.isSamePlace(as: context) == true
            let before = profileBeforeVPN.flatMap { id in
                usable.first { $0.id == id && $0.activatesWithVPN != true && (samePlace || $0.matches(context, networks: networks(of: $0.id))) }
            }
            let leavesVPNProfile = vpnDropped && activeProfile?.activatesWithVPN == true
            target = leavesVPNProfile && (selected == nil || selected?.isFallback == true) ? before ?? selected : selected
        }
        if let target { move(to: target, rememberingPlace: launching ? nil : context, announce: !launching) }
    }

    private func move(to target: Profile, rememberingPlace place: NetworkContext?, announce: Bool) {
        guard target.id != activeProfileID else { return }
        if target.activatesWithVPN == true, activeProfile?.activatesWithVPN != true {
            profileBeforeVPN = place == nil ? nil : activeProfileID
            profileBeforeVPNPlace = place
        }
        switchProfile(target.id)
        if announce { noticeProfileSwitch(to: target) }
    }

    private func confirmProfileForNetwork() {
        profileNetwork = network.fingerprint
        pushConfiguration()
    }

    func appliesHere(_ profile: Profile) -> Bool { profile.isFallback || isHere(profile.machineID) }

    private func profileForThisNetwork(among usable: [Profile]) -> Profile? {
        if let scheduled = scheduledProfileID.flatMap({ id in usable.first { $0.id == id } }) { return scheduled }
        let selected = ProfileSwitcher.select(from: usable, for: network, networks: profileNetworks)
        if network.isVPNConnected, selected?.activatesWithVPN == true { return selected }
        if let active = usable.first(where: { $0.id == activeProfileID }), active.matches(network, networks: networks(of: active.id)),
           !active.isFallback || selected?.isFallback != false {
            return active
        }
        return selected
    }

    func reselectProfileForNetwork(edited: UUID? = nil) {
        guard settings.switchProfilesAutomatically, networkReported, scheduledProfileID == nil else { return }
        defer { confirmProfileForNetwork() }
        if let edited, edited != activeProfileID,
           let profile = profiles.first(where: { $0.id == edited }), !profile.isFallback,
           !profile.matches(network, networks: networks(of: profile.id)) { return }
        guard let target = profileForThisNetwork(among: profiles.filter(appliesHere)) else { return }
        move(to: target, rememberingPlace: network, announce: true)
    }
}
