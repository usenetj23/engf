import Foundation
import ENGFCore

extension AppModel {
    public var separatorNames: [(id: UUID, name: String)] { ruleSeparators.map { ($0.id, $0.name) } }

    public func shortcutUpdateBlocklists(_ id: UUID?) async throws -> [String] {
        let subscribed = blocklists.filter { $0.remoteURL != nil && (id == nil || $0.id == id) }
        if id != nil && subscribed.isEmpty { throw ShortcutError.unknownItem }
        auditShortcut("updateBlocklists")
        for list in subscribed { await refreshBlocklist(list.id) }
        return subscribed.compactMap { old in
            guard let list = blocklists.first(where: { $0.id == old.id }) else { return nil }
            return "\(list.name): \(list.updateProblem.map { shown($0) } ?? tr("\(list.entries.count) entries"))"
        }
    }

    public func shortcutHosts(_ id: UUID?) async throws -> String {
        try requireLowering()
        if let id, !hostsProfiles.contains(where: { $0.id == id }) { throw ShortcutError.unknownItem }
        let before = activeHostsProfile?.id
        let target = id ?? before
        if let target { setHostsProfileOn(target, id != nil) }
        await applyHosts(restoringOriginal: id == nil)
        let done = id != nil ? hostsAreApplied : hostsOriginal.map { $0 == systemHostsText() } ?? false
        guard done else {
            if let before { setHostsProfileOn(before, true) } else if let target { setHostsProfileOn(target, false) }
            throw ShortcutError.hostsNotChanged
        }
        auditShortcut("hosts")
        return id != nil ? tr("Hosts file: \(activeHostsProfile?.name ?? "")") : tr("Hosts file: restored")
    }
}
