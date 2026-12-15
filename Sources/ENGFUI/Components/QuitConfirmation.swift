import AppKit
import ENGFCore

extension NSApplication {
    public func terminateFromTask() {
        RunLoop.main.perform { MainActor.assumeIsolated { NSApp.terminate(nil) } }
    }
}

extension AppModel {
    public func quit() {
        if settings.askBeforeQuitting {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = "Quit eNGF?"
            alert.informativeText = Self.quitMessage(status: status, filterEnabled: filterEnabled, mode: mode, showAlerts: settings.showAlerts)
            alert.addButton(withTitle: "Quit")
            alert.addButton(withTitle: "Cancel")
            alert.showsSuppressionButton = true
            alert.suppressionButton?.title = "Don’t ask again"
            let response = alert.runModal()
            guard response == .alertFirstButtonReturn else { return }
            if alert.suppressionButton?.state == .on { updateSettings { $0.askBeforeQuitting = false } }
        }
        NSApp.terminate(nil)
    }

    nonisolated static func quitMessage(status: FilterStatus, filterEnabled: Bool, mode: OperatingMode, showAlerts: Bool) -> String {
        guard status == .active, filterEnabled else {
            return "eNGF stops showing connections until it opens again."
        }
        switch mode {
        case .alert where showAlerts:
            return "Rules keep applying, but connections that would show an alert are allowed until eNGF opens again."
        case .silentDeny:
            return "Rules and Silent Deny keep applying while eNGF is closed."
        case .alert, .silentAllow:
            return "Rules keep applying while eNGF is closed."
        }
    }
}
