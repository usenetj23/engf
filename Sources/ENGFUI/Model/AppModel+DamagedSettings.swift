import ENGFCore
import Foundation

extension AppModel {
    var skippedRowsProblem: String? {
        guard skippedRowsHeld > 0 else { return nil }
        if sentDespiteRows { return tr("\(skippedRowsHeld) saved rules, groups or profiles could not be read and are left out. They stay in the database unchanged.") }
        return tr("\(skippedRowsHeld) saved rules, groups, profiles or lists could not be read. The filter keeps the rules it has until you go on without them.")
    }

    func acceptSkippedRows() {
        guard skippedRowsHeld > 0, permitsChange(by: .user) else { return }
        persist(.setting(StoreKey.acceptedSkippedRows, String(skippedRowsHeld)))
        auditLog?.append("unreadable rows", "went on without \(skippedRowsHeld)")
        skippedRowsHeld = 0
        pushConfiguration()
        refreshDNSResolver()
    }

    var damagedSettingsProblem: String? {
        let all = damagedSettings, names = all.ofFilter + all.ofEndpoint + all.ofDNS
        guard !names.isEmpty else { return nil }
        let listed = names.formatted(.list(type: .and).locale(Localization.locale))
        if holdsForSettings, !all.ofFilter.isEmpty { return tr("Settings that could not be read: \(listed). The filter keeps the rules it has until they are set again.") }
        if !all.ofEndpoint.isEmpty { return tr("Settings that could not be read: \(listed). The Endpoint Security extension keeps what it has until they are set again.") }
        if !all.ofDNS.isEmpty { return tr("Settings that could not be read: \(listed). DNS protection stays as it is until they are set again.") }
        return tr("Settings that could not be read: \(listed). Defaults are used until they are set again.")
    }

    private var holdsForSettings: Bool { !damagedSettings.ofFilter.isEmpty && !sentDespiteDamage }
    var holdsForRows: Bool { skippedRowsHeld > 0 && !sentDespiteRows }
    var holdsFilterBack: Bool { holdsForSettings || holdsForRows }

    func endHoldingBack() { endHoldingBack(alsoWithoutRows: true) }

    func endHoldingBackAsStricter() { endHoldingBack(alsoWithoutRows: wasLooseAtLoad) }

    private func endHoldingBack(alsoWithoutRows: Bool) {
        let hadRows = holdsForRows
        guard holdsForSettings || hadRows && alsoWithoutRows else { return }
        sentDespiteDamage = true
        if hadRows, alsoWithoutRows {
            sentDespiteRows = true
            refreshDNSResolver()
        }
        auditLog?.append("damaged settings", "defaults \(holdsFilterBack ? "to be sent once the rows are accepted" : "sent") for \(damagedSettings.ofFilter.joined(separator: ", ")), \(sentDespiteRows ? skippedRowsHeld : 0) rows left out")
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
