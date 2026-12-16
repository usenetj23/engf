import SwiftUI
import ENGFCore

struct GeneralSettings: View {
    @State private var isLegalNoticeShown = false
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section("Filter Status") {
                LabeledContent {
                    Text(model.statusSubtitle).foregroundStyle(.secondary)
                } label: {
                    HStack(spacing: Theme.Spacing.s) {
                        LiveDot(isLive: model.status.isLive, color: model.status.isFiltering ? Theme.allowed : Theme.attention, pulses: false)
                        Text(model.status.text)
                    }
                }
                .accessibilityElement(children: .combine)
            }
            .settingsAnchor("Filter Status")
            Section("App") {
                Toggle("Open eNGF at login", isOn: model.setting(\.launchAtLogin))
                    .infoHelp("Start eNGF when you log in. macOS may ask you to approve it in System Settings, Login Items.", more: "eNGF registers itself as a login item so that it opens after you sign in. macOS may ask you to approve it in System Settings, Login Items; until you do, an Approval needed row shows here and eNGF does not open at login.")
                if model.loginItemStatus == .requiresApproval {
                    LabeledContent("Approval needed") {
                        Button("Open Login Items…") { model.openLoginItemSettings() }
                            .help("Open the Login Items pane in System Settings to approve eNGF")
                    }
                    .help("macOS has not yet approved eNGF as a login item, so it does not open at login. Approve it in System Settings, Login Items.")
                }
                Toggle("Show Dock icon", isOn: model.setting(\.showDockIcon))
                    .disabled(!model.settings.showMenuBarIcon)
                    .infoHelp("With the menu bar icon hidden, the Dock icon always shows. It also shows while an eNGF window is open.", more: "Choose whether eNGF keeps an icon in the Dock. This switch is unavailable while the menu bar icon is hidden, because then the Dock icon always shows. The Dock icon also shows while an eNGF window is open.")
                Toggle("Ask before quitting", isOn: model.setting(\.askBeforeQuitting))
                    .infoHelp("Ask for confirmation on Command Q and on Quit in the menu bar panel.", more: "When on, quitting eNGF with Command Q or with Quit in the menu bar panel asks you to confirm first. When off, eNGF quits at once.")
                Toggle("Open Network Monitor with ⌃⌥⌘M from any application", isOn: model.setting(\.monitorShortcut))
                    .infoHelp("Open the Network Monitor with Control Option Command M while any application is in front. Needs no permission, eNGF registers only this key combination and does not watch the keyboard. Off by default.", more: "Registers the key combination Control Option Command M so that the Network Monitor opens from any application. It needs no permission: eNGF registers only this one combination and does not watch the keyboard. Off by default.")
                Picker("Network Monitor history", selection: model.setting(\.monitorActivityStyle)) {
                    ForEach(MonitorActivityStyle.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .infoHelp("Draw the History column as the last minute, or as a meter of the current rate.", more: "Chooses what the History column of the Network Monitor shows for each connection: bars for the last minute, or a meter of the current rate, upload above download. The column starts hidden; show it from the menu of the table header.")
                Picker("Appearance", selection: model.setting(\.appearance)) {
                    Text("System").tag(AppearanceChoice.system)
                    Text("Light").tag(AppearanceChoice.light)
                    Text("Dark").tag(AppearanceChoice.dark)
                }
                    .infoHelp("Use the light or dark look, or follow the system setting.", more: "System follows the appearance chosen in macOS. Light and Dark keep eNGF in that look whatever macOS uses.")
                .pickerStyle(.segmented)
                Picker("Speeds", selection: model.setting(\.ratesInBits)) {
                    Text("Bytes").tag(false)
                    Text("Bits").tag(true)
                }
                    .infoHelp("Show traffic speeds in bytes or in bits per second.", more: "Chooses the unit of every traffic speed eNGF shows, such as in the Network Monitor and the menu bar. Bytes shows bytes per second and Bits shows bits per second.")
                .pickerStyle(.segmented)
            }
            .settingsAnchor("App")
            menuBarSection
            Section {
                Toggle("Require authentication to change settings", isOn: model.setting(\.settingsEditingProtected))
                    .infoHelp("Ask for Touch ID or your password before settings and rules can be changed.", more: "When on, changing settings or rules asks for Touch ID or your password first. Reading them stays possible while locked unless you also turn on hiding rules and activity. The lock engages again as set below.")
                Toggle("Ignore remote and synthetic clicks on alerts and settings", isOn: Binding(
                    get: { model.settings.ignoreSyntheticInput },
                    set: { on in model.updateSettingsFromWindow { $0.ignoreSyntheticInput = on } }))
                        .infoHelp("Refuse clicks and key presses that other programs post on alerts and settings. Off by default.", more: "Refuses clicks and key presses that another program posts to eNGF on alerts and settings, so that only real input from you answers an alert or changes a setting. Off by default.")
                if model.settings.settingsEditingProtected {
                    Toggle("Also hide rules and activity", isOn: model.setting(\.lockHidesContent))
                        .infoHelp("While locked, also hide the rules and activity. One unlock then serves the whole app until it locks again.", more: "While the settings are locked, the rules and the activity are hidden too. One unlock then serves the whole app until it locks again. Shown only while authentication for changes is required.")
                    Picker("Lock again after", selection: model.setting(\.lockAfterMinutes)) {
                        Text("Never").tag(0)
                        ForEach([1, 5, 15, 60], id: \.self) { Text($0 == 1 ? "1 minute" : "\($0) minutes").tag($0) }
                    }
                        .infoHelp("Lock again this long after unlocking. Never keeps it unlocked until you lock it by hand or the screen locks.", more: "How long the settings stay unlocked after you authenticate: 1, 5, 15 or 60 minutes. Never keeps them unlocked until you lock them with Lock Now or the screen locks.")
                    LabeledContent("Settings lock") {
                        Button("Lock Now") { model.lockSettings() }
                            .help("Lock the settings now")
                    }
                    .help("Lock the settings and rules now, so that changing them asks for Touch ID or your password again. Available while authentication for changes is required.")
                    LabeledContent("Failed unlock attempts") {
                        Text(TamperText.failedUnlocks(model.failedUnlocks))
                            .foregroundStyle(model.failedUnlocks.count > 0 ? Theme.attention : .secondary)
                    }
                    .help("Wrong passwords and fingerprints that did not match since the last successful unlock. Each attempt is also written to the audit log.")
                }
            } header: {
                Text("Settings Lock")
            }
            .settingsAnchor("Settings Lock")
            if model.uninstaller != nil {
                Section {
                    Button("Uninstall eNGF…") { model.uninstall() }
                        .help("Remove eNGF from this Mac. You are asked whether to keep your data.")
                }
            }
            if let updater = model.softwareUpdater { updatesSection(updater) }
            aboutSection
        }
        .formStyle(.grouped)
        .onAppear { model.syncLoginItem() }
        .sheet(isPresented: $isLegalNoticeShown) { LegalNoticeSheet() }
    }

    private var menuBarSection: some View {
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
            .disabled(!model.settings.showMenuBarIcon)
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

    private func updatesSection(_ updater: any SoftwareUpdater) -> some View {
        Section {
            Toggle("Check for updates automatically", isOn: Binding(get: { updater.automaticallyChecksForUpdates },
                                                                    set: { updater.automaticallyChecksForUpdates = $0 }))
                                                                        .infoHelp("Check the update feed named in the build now and then. A build that names no feed makes no update check.", more: "eNGF asks the update feed named in the build whether a newer version exists, now and then. This connects to that feed. A build that names no feed makes no update check at all.")
            LabeledContent {
                Button("Check Now") { updater.checkForUpdates() }.disabled(!updater.canCheckForUpdates)
                    .help("Ask the update feed whether a newer version exists")
            } label: {
                Text("Software update")
                Text(updater.lastUpdateCheckDate.map { "Last checked \($0.formatted(.relative(presentation: .named)))" } ?? "Never checked")
            }
            .help("Check the update feed named in the build for a newer version now. This connects to that feed. A build that names no feed cannot check.")
        } header: {
            Text("Updates")
        }
        .settingsAnchor("Updates")
    }

    private var aboutSection: some View {
        Section("About") {
            HStack(spacing: Theme.Spacing.l) {
                ENGFAppIcon(size: 56)
                VStack(alignment: .leading, spacing: 2) {
                    Text("eNGF").font(.title3.weight(.semibold))
                    Text("Endpoint Next-Generation Firewall for macOS").foregroundStyle(.secondary)
                    Text(versionText).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, Theme.Spacing.xs)
            .accessibilityElement(children: .combine)
            Text("eNGF is a hobby project and completely free. A coffee is a thank you for the work, never a condition.")
                .foregroundStyle(.secondary)
            HStack(spacing: Theme.Spacing.l) {
                if let url = ReportDestinations.main.donateURL {
                    Link("Buy a Coffee", destination: url)
                        .help("Open the donation page in your browser. No feature depends on it.")
                }
                Button("Legal Notice…") { isLegalNoticeShown = true }
                    .help("Show the legal notice")
                Button("Report a Problem…") {
                    model.isProblemReportShown = true
                    model.windowOpener?()
                }
                    .help("Show the diagnostics, with names, addresses and hosts removed. Nothing is sent: you submit the GitHub issue in your browser.")
            }
        }
        .settingsAnchor("About")
    }

    private var versionText: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String
        let build = info?["CFBundleVersion"] as? String
        switch (version, build) {
        case let (v?, b?) where v != b: return "Version \(v) (\(b))"
        case let (v?, _): return "Version \(v)"
        case let (_, b?): return "Build \(b)"
        default: return "Development build"
        }
    }
}
