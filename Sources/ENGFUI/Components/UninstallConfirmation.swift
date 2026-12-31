import AppKit

public protocol AppUninstaller: AnyObject {
    func uninstall(keepingData: Bool) async
}

extension AppModel {
    public func uninstall() {
        guard mayUninstall() else { return }
        Task { await uninstall(confirming: confirmUninstall) }
    }

    func uninstall(confirming: () -> Bool?) async {
        guard let keepingData = confirming(), mayUninstall() else { return }
        await uninstaller?.uninstall(keepingData: keepingData)
    }

    private func mayUninstall() -> Bool { !refusesManagedChange(uninstallIsDisabled, by: .user) && permitsChange(by: .user) }

    private func confirmUninstall() -> Bool? {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = tr("Uninstall eNGF?")
        alert.informativeText = tr("eNGF removes its filter extension, login item and canary files, puts the hosts file back, then moves itself to the Trash. Unless you keep them, your rules and history go to the Trash too and your keys are deleted from the Keychain.")
        alert.addButton(withTitle: tr("Uninstall")).hasDestructiveAction = true
        alert.addButton(withTitle: tr("Cancel"))
        let keep = NSButton(checkboxWithTitle: tr("Keep rules and history"), target: nil, action: nil)
        alert.accessoryView = keep
        guard alert.runVisibly() == .alertFirstButtonReturn else { return nil }
        return keep.state == .on
    }
}
