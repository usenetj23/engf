import Foundation
import Security
import ENGFCore

extension AppModel {
    static let managedCheckSeconds = 5
    nonisolated static var managedTitle: String { tr("Managed by your organization") }

    public var managedSettings: ManagedSettings? { managedState.inForce }

    public var managedRefusal: String? { managedState.refusal }

    public var isManaged: Bool { managedSettings != nil || managedRefusal != nil }

    public var managesMode: Bool { managedSettings?.mode != nil }

    public var managedEnforces: Bool { managedSettings?.enforces == true }

    public var managedLocksSettings: Bool { managedSettings?.locksSettings ?? (managedRefusal != nil) }

    public var uninstallIsDisabled: Bool { managedSettings?.disablesUninstall == true }

    func watchManagedSettings() {
        refreshManagedSettings()
        guard managedWatch == nil else { return }
        managedWatch = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(Self.managedCheckSeconds))
                self?.refreshManagedSettings()
            }
        }
    }

    func refreshManagedSettings() {
        let stamp = ManagedPreferences.stamp(domain: FilterIPC.appBundleID, in: managedFolder)
        defer { askFilterForManagedSettings() }
        guard stamp != managedStamp || managedState.awaitsRelease || (stamp == nil && isManaged) || managedState.isRetried(at: clock()) else { return }
        managedStamp = stamp
        let reading = ManagedPreferences.read(domain: FilterIPC.appBundleID, in: managedFolder, owner: managedOwner)
        var next = managedState
        next.take(reading, at: clock())
        let isNew = next.inForce != managedState.inForce || next.refusal != managedState.refusal
        if next != managedState { managedState = next }
        guard isNew else { return }
        if case .refused(let reason) = reading { auditLog?.append("managed settings refused", reason) }
        if isManaged { lockSettings() }
        followManagedMode()
    }

    private func askFilterForManagedSettings() {
        guard managedSettings == nil, managedRefusal != nil, let heldManagedSettings else { return }
        Task { [weak self] in
            guard let held = await heldManagedSettings(), let self, managedState.adopt(held: held) else { return }
            lockSettings()
            followManagedMode()
        }
    }

    private func followManagedMode() {
        if let managed = managedSettings?.mode {
            modeUnderManagement = modeUnderManagement ?? mode
            mode = managed
        } else if let own = modeUnderManagement {
            modeUnderManagement = nil
            mode = own
        } else {
            return
        }
        pushConfiguration()
    }

    func refusesManagedChange(_ isManagedPart: Bool, by origin: ChangeOrigin) -> Bool {
        guard origin != .app, isManagedPart else { return false }
        fail(Self.managedTitle, tr("Your organization manages this setting with a configuration profile."))
        return true
    }

    nonisolated static func authorizeAdministrator() async -> OSStatus {
        await Task.detached(priority: .userInitiated) {
            var definition: CFDictionary?
            guard AuthorizationRightGet(ManagedPreferences.unlockRight, &definition) == errAuthorizationSuccess,
                  ManagedPreferences.isSound(unlockRight: definition as? [String: Any] ?? [:]) else { return errAuthorizationDenied }
            var ref: AuthorizationRef?
            let created = AuthorizationCreate(nil, nil, [], &ref)
            guard created == errAuthorizationSuccess, let ref else { return created }
            defer { AuthorizationFree(ref, [.destroyRights]) }
            return ManagedPreferences.unlockRight.withCString { name in
                var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
                return withUnsafeMutablePointer(to: &item) { pointer in
                    var rights = AuthorizationRights(count: 1, items: pointer)
                    return AuthorizationCopyRights(ref, &rights, nil, [.extendRights, .interactionAllowed], nil)
                }
            }
        }.value
    }
}

extension AppModel {
    public func managedExport(mode: OperatingMode?, locksSettings: Bool, disablesUninstall: Bool,
                              groupIDs: Set<UUID>) -> (settings: ManagedSettings, leftOut: Int) {
        let chosen = rules.filter { groupIDs.contains($0.groupID) && $0.isEnabled }
        let foreign = Set(groups.filter { !isHere($0.machineID) }.map(\.id))
        let here = chosen.filter { isHere($0.machineID) && !foreign.contains($0.groupID) }
        let (carried, leftOut) = ManagedSettings.carried(by: here)
        return (ManagedSettings(mode: mode, locksSettings: locksSettings, disablesUninstall: disablesUninstall, rules: carried),
                leftOut + chosen.count - here.count)
    }
}
