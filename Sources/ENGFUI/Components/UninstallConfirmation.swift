import AppKit

public protocol AppUninstaller: AnyObject {
    func uninstall(keepingData: Bool) async
}

extension AppModel {
    public func uninstall() {
        guard let uninstaller, !refusesManagedChange(uninstallIsDisabled, by: .user), permitsChange(by: .user) else { return }
        Task { if let keepingData = confirmUninstall() { await uninstaller.uninstall(keepingData: keepingData) } }
    }

    private func confirmUninstall() -> Bool? {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Uninstall eNGF?"
        alert.informativeText = "eNGF removes its filter extension, login item and canary files, puts the hosts file back, "
            + "then moves itself to the Trash. Unless you keep them, your rules and history go to the Trash too "
            + "and your keys are deleted from the Keychain."
        alert.addButton(withTitle: "Uninstall").hasDestructiveAction = true
        alert.addButton(withTitle: "Cancel")
        let keep = NSButton(checkboxWithTitle: "Keep rules and history", target: nil, action: nil)
        alert.accessoryView = keep
        guard alert.runVisibly() == .alertFirstButtonReturn else { return nil }
        return keep.state == .on
    }
}
