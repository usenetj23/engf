import AppKit
import ENGFCore

extension NSApplication {
    public func terminateFromTask() {
        RunLoop.main.perform { MainActor.assumeIsolated { NSApp.terminate(nil) } }
    }
}

extension AppModel {
    public func quit() {
        if mayQuit() { NSApp.terminate(nil) }
    }

    public func mayQuit() -> Bool { !settings.askBeforeQuitting || confirmQuit() }

    private func confirmQuit() -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let question = NSAlert()
        question.messageText = "Quit eNGF?"
        question.informativeText = Self.quitMessage(status: status, filterEnabled: filterEnabled, mode: mode, showAlerts: settings.showAlerts)
        for title in ["Quit", "Cancel"] { question.addButton(withTitle: title) }
        question.showsSuppressionButton = true
        question.suppressionButton?.title = "Don’t ask again"
        let quits = question.runVisibly() == .alertFirstButtonReturn
        if quits, question.suppressionButton?.state == .on { updateSettings { $0.askBeforeQuitting = false } }
        return quits
    }

    nonisolated static func quitMessage(status: FilterStatus, filterEnabled: Bool, mode: OperatingMode, showAlerts: Bool) -> String {
        let isFiltering = status == .active && filterEnabled
        switch (isFiltering, mode, showAlerts) {
        case (false, _, _):
            return "eNGF stops showing connections until it opens again."
        case (true, .alert, true):
            return "Rules keep applying, but connections that would show an alert are allowed until eNGF opens again."
        case (true, .silentDeny, _):
            return "Rules and Silent Deny keep applying while eNGF is closed."
        case (true, .alert, false), (true, .silentAllow, _):
            return "Rules keep applying while eNGF is closed."
        }
    }
}
