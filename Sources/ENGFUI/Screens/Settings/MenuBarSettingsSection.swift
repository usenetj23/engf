import SwiftUI
import ENGFCore

struct MenuBarSettingsSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let iconShown = model.settings.showMenuBarIcon
        Section("Menu Bar") {
            Toggle("Show menu bar icon", isOn: model.setting(\.showMenuBarIcon))
                .infoHelp("Show the eNGF icon in the menu bar. With it hidden, the Dock icon always shows.", more: "Shows or hides the eNGF icon in the menu bar. The items below shape what the icon displays and are unavailable while it is hidden. With the icon hidden, the Dock icon always shows.")
            Group {
                Toggle("Network speed", isOn: model.setting(\.menuBarItem.speed))
                    .infoHelp("Show upload over download speed in the menu bar item.", more: "Adds the current upload and download speed to the menu bar item, upload above download. The unit follows the Speeds setting in the App section.")
                Picker("Traffic graph", selection: model.setting(\.menuBarItem.graph)) {
                    ForEach(MenuBarItemStyle.Graph.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                    .infoHelp("Draw traffic in the menu bar item as a history or as a meter of the current rate.", more: "Bars and Line draw the last updates of the traffic rate. 5 minutes draws the traffic of the last 5 minutes in half minute bars, whatever the update interval. Meter lights more segments the faster the current rate is, two for each factor of ten.")
                .pickerStyle(.segmented)
                Toggle("Operating mode", isOn: model.setting(\.menuBarItem.mode))
                    .infoHelp("Show the symbol of the operating mode in the menu bar item.", more: "Adds a symbol to the menu bar item that shows the current operating mode, which decides what happens to a connection no rule covers.")
                Toggle("Blocked count", isOn: model.setting(\.menuBarItem.blocked))
                    .infoHelp("Show the connections blocked in the last 5 minutes in the menu bar item.", more: "Adds the number of connections blocked in the last 5 minutes to the menu bar item.")
                MenuBarItemControls()
            }
            .disabled(!iconShown)
            LabeledContent("Panel shortcut") {
                HStack(spacing: Theme.Spacing.s) {
                    if let problem = model.panelShortcutProblem {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention)
                            .help(problem).accessibilityLabel(problem)
                    }
                    Picker("Panel shortcut", selection: model.setting(\.panelShortcut)) {
                        ForEach(PanelShortcut.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    .labelsHidden()
                    .fixedSize()
                }
                .infoHelp("Open the menu bar panel as a window that stays on top, from any application.", more: "Opens the menu bar panel as a separate window, at the same size and always in front, from any application. Press the same keys again to close it while it is in front. The panel in the menu bar itself cannot be opened by a key. Needs no permission: eNGF registers only this one combination and does not watch the keyboard. Off by default. The Detach button in the menu bar panel opens the same window.")
            }
            Picker("Speed above the panel chart", selection: model.setting(\.panelRates)) {
                ForEach(PanelRates.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp("Show the current upload and download speed above the chart of the menu bar panel.", more: "Shows the current upload and download speed above the chart of the menu bar panel. Automatic shows it only while the menu bar item does not show the speed itself. The panel keeps its size.")
            MenuBarSectionsList()
            LabeledContent("Panel widgets") {
                Button("Edit Widgets…") {
                    model.isEditingWidgets = true
                    model.openWindow(id: AppModel.detachedPanelWindowID)
                }
            }
            .disabled(model.isSettingsLocked)
            .infoHelp("Choose the widgets of the menu bar panel, their size and order.", more: "Opens the panel in its own window with the widget editor: add a widget with its plus button, remove it with minus, change its size in its lower right corner and drag it to another place. The same editor opens from the Edit Widgets button at the bottom of the menu bar panel. The panel keeps its size and scrolls when the widgets do not fit.")
        }
        .settingsAnchor("Menu Bar")
    }
}
