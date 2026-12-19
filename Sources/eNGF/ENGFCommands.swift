import SwiftUI
import ENGFUI

struct ENGFCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            if let updater = model.softwareUpdater { CheckForUpdatesButton(updater: updater) }
        }
        CommandGroup(replacing: .appTermination) {
            if model.uninstaller != nil {
                Button("Uninstall eNGF…") { model.uninstall() }
                Divider()
            }
            Button("Quit eNGF") { model.quit() }.keyboardShortcut("q", modifiers: .command)
        }
        CommandGroup(replacing: .newItem) {
            Button("New Rule…") { model.presentNewRuleEditor() }.keyboardShortcut("n", modifiers: .command)
        }
        CommandGroup(after: .textEditing) {
            Button("Find") { model.searchFocusToken += 1 }.keyboardShortcut("f", modifiers: .command)
        }
        CommandGroup(after: .help) {
            Button("Focus eNGF") { bringForward { model.windowOpener?() } }
                .keyboardShortcut("n", modifiers: [.command, .control, .option])
            Button("What Was Blocked…") { bringForward { openWindow(id: AppModel.whatWasBlockedWindowID) } }
            Button("Statistics") { bringForward { openWindow(id: AppModel.statisticsWindowID) } }
            Button("Network Tools") { bringForward { openWindow(id: AppModel.networkToolsWindowID) } }
            Button("Show Waiting Alerts") { model.showPendingAlerts() }
                .disabled(model.pendingAlerts.isEmpty)
            Divider()
            ReportProblemMenu(model: model)
        }
        CommandMenu("Go") {
            ForEach(model.goMenuRoutes) { route in
                if let key = route.shortcutKey {
                    Button(route.title) { model.navigate(to: route) }.keyboardShortcut(key, modifiers: .command)
                }
            }
        }
    }

    private func bringForward(_ show: () -> Void) {
        NSApp.activate(ignoringOtherApps: true)
        show()
    }
}
