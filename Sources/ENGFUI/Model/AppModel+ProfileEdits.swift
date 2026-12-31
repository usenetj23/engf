import Foundation
import ENGFCore

extension AppModel {
    public enum ProfilePreset: Sendable { case standard, publicWiFi }

    private var nextProfileSlot: Int { Self.slot(after: profiles.map(\.sortOrder)) }

    private func appendProfile(_ profile: Profile) -> Profile {
        let profile = withoutListsOfMissingGroups(profile)
        profiles.append(profile)
        persist(.profiles([profile]))
        return profile
    }

    @discardableResult
    public func addProfile(name: String, preset: ProfilePreset = .standard) -> Profile {
        let publicWiFi = preset == .publicWiFi
        var groupIDs = Set(groups.filter(\.isEnabled).map(\.id))
        if publicWiFi { groupIDs.remove(LocalDiscovery.groupID) }
        var made = Profile(name: name, symbolName: publicWiFi ? "wifi.exclamationmark" : "person.crop.circle",
                           incomingDefault: .deny, autoSwitch: false, enabledGroupIDs: groupIDs,
                           enabledBlocklistIDs: Set(blocklists.filter(\.isEnabled).map(\.id)), sortOrder: nextProfileSlot)
        if publicWiFi { made.trustsLocalNetwork = false }
        return appendProfile(made)
    }

    @discardableResult
    public func duplicateProfile(_ id: UUID) -> Profile? {
        guard let original = profiles.first(where: { $0.id == id }) else { return nil }
        var copy = original
        copy.id = UUID()
        copy.name = original.name + " copy"
        copy.isFallback = false
        copy.autoSwitch = false
        copy.sortOrder = nextProfileSlot
        return appendProfile(copy)
    }

    public func releaseFallback(_ profileID: UUID) {
        guard profiles.first(where: { $0.id == profileID })?.isFallback == true, profiles.count > 1, permitsChange(by: .user),
              var heir = Self.firstInOrder(profiles.filter { $0.id != profileID }) else { return }
        heir.isFallback = true
        updateProfile(heir, by: .app)
    }

    static func firstInOrder(_ list: [Profile]) -> Profile? {
        list.min { ($0.sortOrder, $0.name) < ($1.sortOrder, $1.name) }
    }

    func editProfile(_ id: UUID, by origin: ChangeOrigin = .user, _ change: (inout Profile) -> Void) {
        guard var profile = profiles.first(where: { $0.id == id }) else { return }
        change(&profile)
        updateProfile(profile, by: origin)
    }

    public func updateProfile(_ profile: Profile, by origin: ChangeOrigin = .user) {
        let former = profiles
        guard let before = former.first(where: { $0.id == profile.id }),
              changeSetup([.change(followingGroups(profile, before: before))], by: origin, isPart: true),
              let saved = profiles.first(where: { $0.id == profile.id }) else { return }
        persist(.profiles(zip(former, profiles).compactMap { $0 != $1 || $1.id == saved.id ? $1 : nil }))
        if saved.id == activeProfileID {
            if before.mode != saved.mode { adoptMode(saved.mode) }
            if before.dnsDomainResolvers != saved.dnsDomainResolvers { refreshDNSResolver() }
            pushConfiguration()
        }
        if before.switching != saved.switching { reselectProfileForNetwork(edited: saved.id) }
    }

    public func deletionBlocker(for profile: Profile) -> String? {
        guard profiles.count > 1 else { return tr("The last profile can’t be deleted.") }
        if profile.id == activeProfileID { return tr("“\(profile.title)” is active. Activate another profile before deleting it.") }
        if profile.isFallback { return tr("“\(profile.title)” is the fallback profile. Make another profile the fallback before deleting it.") }
        return nil
    }

    @discardableResult
    public func deleteProfile(_ id: UUID) -> Bool {
        guard let doomed = profiles.first(where: { $0.id == id }), deletionBlocker(for: doomed) == nil,
              changeSetup([.delete(.profiles, id)], by: .user, isPart: true) else { return false }
        persist(.deleteProfile(id))
        if profileNetworks.removeValue(forKey: id) != nil { persistProfileNetworks() }
        return true
    }

    public func setGroup(_ groupID: UUID, enabled: Bool, in profileID: UUID, by origin: ChangeOrigin = .user) {
        guard let profile = profiles.first(where: { $0.id == profileID }), profile.enabledGroupIDs.contains(groupID) != enabled,
              permitsChange(by: origin, raisesProtection: enabled) else { return }
        editProfile(profileID, by: .app) { $0.enabledGroupIDs.toggle(groupID, on: enabled) }
    }

    public func setBlocklist(_ listID: UUID, enabled: Bool, in profileID: UUID, by origin: ChangeOrigin = .user) {
        guard let profile = profiles.first(where: { $0.id == profileID }), profile.enabledBlocklistIDs.contains(listID) != enabled,
              permitsChange(by: origin, raisesProtection: enabled) else { return }
        let name = blocklists.first { $0.id == listID }?.name ?? listID.uuidString
        auditLog?.append("profile blocklist", "\(profile.name): \(name) \(enabled ? "on" : "off")")
        editProfile(profileID, by: .app) { $0.enabledBlocklistIDs.toggle(listID, on: enabled) }
    }

    public func addCurrentNetwork(to profileID: UUID) {
        guard let ssid = network.ssid,
              profiles.first(where: { $0.id == profileID })?.wifiNetworks.contains(ssid) == false else { return }
        editProfile(profileID) { $0.wifiNetworks.append(ssid) }
    }

    func enforceSingleFallback() {
        let wanted = Self.withSingleFallback(profiles), changed = zip(profiles, wanted).compactMap { $0 != $1 ? $1 : nil }
        guard !changed.isEmpty else { return }
        profiles = wanted
        if !rowsSkippedAtLoad { persist(.profiles(changed)) }
    }

    static func withSingleFallback(_ profiles: [Profile]) -> [Profile] {
        let marked = profiles.filter(\.isFallback)
        guard marked.count != 1, let keep = firstInOrder(marked.isEmpty ? profiles : marked)?.id else { return profiles }
        return profiles.map { profile in
            var result = profile
            result.isFallback = profile.id == keep
            return result
        }
    }
}

extension Set {
    mutating func toggle(_ member: Element, on: Bool) {
        if on { insert(member) } else { remove(member) }
    }
}
