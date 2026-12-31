import ENGFCore
import Foundation

extension AppModel {
    var damagedSettingsProblem: String? {
        let all = damagedSettings, names = all.ofFilter + all.ofEndpoint + all.ofDNS
        guard !names.isEmpty else { return nil }
        let listed = names.formatted(.list(type: .and).locale(Localization.locale))
        if holdsFilterBack { return tr("Settings that could not be read: \(listed). The filter keeps the rules it has until they are set again.") }
        if !all.ofEndpoint.isEmpty { return tr("Settings that could not be read: \(listed). The Endpoint Security extension keeps what it has until they are set again.") }
        if !all.ofDNS.isEmpty { return tr("Settings that could not be read: \(listed). DNS protection stays as it is until they are set again.") }
        return tr("Settings that could not be read: \(listed). Defaults are used until they are set again.")
    }

    var holdsFilterBack: Bool { !damagedSettings.ofFilter.isEmpty && !sentDespiteDamage }

    func endHoldingBack() {
        guard holdsFilterBack else { return }
        sentDespiteDamage = true
        auditLog?.append("damaged settings", "defaults sent for \(damagedSettings.ofFilter.joined(separator: ", "))")
    }

    func noteSetAnew(from before: AppSettings) {
        guard !damagedSettings.all.isEmpty, let old = Self.members(of: before), let new = Self.members(of: settings) else { return }
        releaseDamaged(Set(damagedSettings.all.filter { old[$0] != new[$0] }))
    }

    func acceptDamagedSettings() {
        guard !damagedSettings.all.isEmpty, permitsChange(by: .user) else { return }
        heldSettingKeys.remove(StoreKey.appSettings)
        persist(.acceptDamagedSettings)
        persistSettings(replacing: settings)
        auditLog?.append("damaged settings", "defaults taken for \(damagedSettings.all.joined(separator: ", "))")
        releaseDamaged(Set(damagedSettings.all))
    }

    private func releaseDamaged(_ names: Set<String>) {
        guard !names.isEmpty else { return }
        let (heldFilter, heldEndpoint, heldDNS) = (!damagedSettings.ofFilter.isEmpty, !damagedSettings.ofEndpoint.isEmpty, !damagedSettings.ofDNS.isEmpty)
        damagedSettings.remove(names)
        if heldFilter, damagedSettings.ofFilter.isEmpty { pushConfiguration() }
        if heldEndpoint, damagedSettings.ofEndpoint.isEmpty { syncCaptureAccess() }
        if heldDNS, damagedSettings.ofDNS.isEmpty { refreshDNSResolver() }
    }

    private static func members(of settings: AppSettings) -> [String: NSObject]? {
        (try? JSONSerialization.jsonObject(with: JSONEncoder().encode(settings))) as? [String: NSObject]
    }
}
