import Foundation
import ENGFCore

extension AppModel {
    public func removeSystemChanges(keepingData: Bool) async -> [String] {
        var left: [String] = []
        canaryMonitor?.removeCanaries()
        resumePausedPrograms()
        if hostsDifferFromOriginal {
            await applyHosts(restoringOriginal: true)
            if hostsDifferFromOriginal { left.append(tr("The hosts file still holds what eNGF wrote to it.")) }
        }
        refreshHostsAccess()
        if hostsCanWrite {
            await revokeHostsAccess()
            if hostsCanWrite { left.append(tr("Programs that run as you can still change the hosts file.")) }
        }
        if let problem = removeWidgetData() { left.append(problem) }
        if !keepingData {
            for id in settings.secrets.keys { intelCredentials?.removeAPIKey(for: id) }
            for list in blocklists { feedCredentials.removeAPIKey(for: list.id) }
            for provider in AIProvider.allCases { aiCredentials.removeAPIKey(for: Self.keyID(provider)) }
            ruleSyncTask?.cancel()
            settings.ruleSyncFolders = []
            syncKeyStore.removeAPIKey(for: Self.syncIdentityKeyID)
            configurationSealStore?.removeAPIKey(for: ConfigurationSeal.account)
            configurationSealStore = nil
            (evidenceKeys as? KeychainVaultKey)?.delete()
        }
        return left
    }

    func removeWidgetData(container: URL? = WidgetSnapshotStore.containerURL()) -> String? {
        widgetPublisher = nil
        guard let container, !WidgetSnapshotStore.remove(from: container) else { return nil }
        return tr("The widget data in \(container.path) could not be deleted.")
    }
}
