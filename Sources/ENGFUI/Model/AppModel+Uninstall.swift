import Foundation
import ENGFCore

extension AppModel {
    public func removeSystemChanges(keepingData: Bool) async -> [String] {
        var left: [String] = []
        canaryMonitor?.removeCanaries()
        if hostsDifferFromOriginal {
            await applyHosts(restoringOriginal: true)
            if hostsDifferFromOriginal { left.append("The hosts file still holds what eNGF wrote to it.") }
        }
        refreshHostsAccess()
        if hostsCanWrite {
            await revokeHostsAccess()
            if hostsCanWrite { left.append("Programs that run as you can still change the hosts file.") }
        }
        if !keepingData {
            for id in settings.secrets.keys { intelCredentials?.removeAPIKey(for: id) }
            for list in blocklists { feedCredentials.removeAPIKey(for: list.id) }
        }
        return left
    }
}
