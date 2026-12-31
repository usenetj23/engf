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
        question.messageText = tr("Quit eNGF?")
        question.informativeText = Self.quitMessage(status: status, filterEnabled: filterEnabled, mode: mode, showAlerts: settings.showAlerts,
                                                     blocksWhenClosed: settings.blocksWhenClosed)
        for title in [tr("Quit##engf"), tr("Cancel")] { question.addButton(withTitle: title) }
        question.showsSuppressionButton = true
        question.suppressionButton?.title = tr("Don’t ask again")
        let quits = question.runVisibly() == .alertFirstButtonReturn
        if quits, question.suppressionButton?.state == .on { updateSettings { $0.askBeforeQuitting = false } }
        return quits
    }

    nonisolated static func quitMessage(status: FilterStatus, filterEnabled: Bool, mode: OperatingMode, showAlerts: Bool,
                                        blocksWhenClosed: Bool) -> String {
        let isFiltering = status == .active && filterEnabled
        if isFiltering, mode == .alert, blocksWhenClosed {
            return tr("Rules keep applying, and connections eNGF would ask about are blocked until it opens again.")
        }
        switch (isFiltering, mode, showAlerts) {
        case (false, _, _):
            return tr("eNGF stops showing connections until it opens again.")
        case (true, .alert, true):
            return tr("Rules keep applying, but connections that would show an alert are allowed until eNGF opens again.")
        case (true, .silentDeny, _):
            return tr("Rules and Silent Deny keep applying while eNGF is closed.")
        case (true, .alert, false), (true, .silentAllow, _):
            return tr("Rules keep applying while eNGF is closed.")
        }
    }

    var wouldBlockAppleServices: Bool {
        let service = AppIdentity(name: "apsd", path: "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd", signing: .apple)
        return ["courier.push.apple.com", "ocsp2.apple.com", "gdmf.apple.com"].contains { host in
            let endpoint = Endpoint(host: host, ip: "17.0.0.1", port: 443, transport: .tcp)
            return evaluate(ConnectionRequest(app: service, endpoint: endpoint, direction: .outgoing, interface: network.interfaces.first ?? .wifi), now: clock())?.action == .ask
        }
    }
}
