import SwiftUI
import ENGFCore

struct GeneralSettings: View {
    @Environment(AppModel.self) private var model
    @State private var isLegalNoticeShown = false

    var body: some View {
        Form {
            FilterStatusSection()
            AppBehaviourSection()
            MenuBarSettingsSection()
            SettingsLockSection()
            if model.uninstaller != nil {
                Section {
                    if model.uninstallIsDisabled { ManagedNotice() }
                    Button(tr("Uninstall eNGF…")) { model.uninstall() }
                        .help(tr("Remove eNGF from this Mac. You are asked whether to keep your data."))
                        .disabled(model.uninstallIsDisabled)
                }
            }
            if let updater = model.softwareUpdater { UpdatesSection(updater: updater) }
            AboutSection(isLegalNoticeShown: $isLegalNoticeShown)
        }
        .formStyle(.grouped)
        .onAppear(perform: model.syncLoginItem)
        .sheet(isPresented: $isLegalNoticeShown) { LegalNoticeSheet() }
    }
}

private struct FilterStatusSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section(tr("Filter Status")) {
            let status = model.status
            LabeledContent {
                Text(model.statusSubtitle).foregroundStyle(.secondary)
            } label: {
                Label {
                    Text(status.text)
                } icon: {
                    LiveDot(isLive: model.status.isLive, color: model.status.isFiltering ? Theme.allowed : Theme.attention, pulses: false)
                }
                .labelStyle(StatusDotLabelStyle())
            }
            .accessibilityElement(children: .combine)
            if model.offersFilterReinstall {
                LabeledContent(tr("Filter extension")) {
                    Button(tr("Reinstall Filter")) { model.reinstallFilter?() }
                        .help(tr("Ask macOS to install the filter extension this version of eNGF carries"))
                }
            }
        }
        .settingsAnchor("Filter Status")
    }
}

private struct StatusDotLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            configuration.icon
            configuration.title
        }
    }
}

private struct AppBehaviourSection: View {
    @Environment(AppModel.self) private var model

    @State private var language = AppLanguage.chosen()

    var body: some View {
        Section(tr("App")) {
            Picker(tr("Language"), selection: $language) {
                Text(tr("System")).tag(String?.none)
                Divider()
                ForEach(AppLanguage.available(), id: \.code) { Text(verbatim: $0.name).tag(String?.some($0.code)) }
            }
            .onChange(of: language) { AppLanguage.choose(language) }
            .infoHelp(tr("Choose the language of eNGF. It changes when eNGF starts again."), more: tr("System follows the languages chosen in macOS. A language chosen here is for eNGF alone, the same setting as in System Settings, General, Language & Region. The command line tool, exported files, the audit log, syslog and webhooks stay in English, because other programs read them."))
            if language != AppLanguage.atStart {
                LabeledContent(tr("Changes after a restart")) {
                    Button(tr("Restart eNGF"), action: restart)
                        .help(tr("Quit eNGF and open it again in the chosen language. The filter keeps your rules meanwhile."))
                }
            }
            Toggle(tr("Open eNGF at login"), isOn: model.setting(\.launchAtLogin))
                .infoHelp(tr("Start eNGF when you log in. macOS may ask you to approve it in System Settings, Login Items."), more: tr("eNGF registers itself as a login item so that it opens after you sign in. macOS may ask you to approve it in System Settings, Login Items; until you do, an Approval needed row shows here and eNGF does not open at login."))
            if model.loginItemStatus == .requiresApproval {
                LabeledContent(tr("Approval needed")) {
                    Button(tr("Open Login Items…"), action: model.openLoginItemSettings)
                        .help(tr("Open the Login Items pane in System Settings to approve eNGF"))
                }
                .help(tr("macOS has not yet approved eNGF as a login item, so it does not open at login. Approve it in System Settings, Login Items."))
            }
            let menuBarIconHidden = !model.settings.showMenuBarIcon
            Toggle(tr("Show Dock icon"), isOn: model.setting(\.showDockIcon))
                .disabled(menuBarIconHidden)
                .infoHelp(tr("With the menu bar icon hidden, the Dock icon always shows. It also shows while an eNGF window is open."), more: tr("Choose whether eNGF keeps an icon in the Dock. This switch is unavailable while the menu bar icon is hidden, because then the Dock icon always shows. The Dock icon also shows while an eNGF window is open."))
            Toggle(tr("Ask before quitting"), isOn: model.setting(\.askBeforeQuitting))
                .infoHelp(tr("Ask for confirmation on Command Q and on Quit eNGF in the menu bar panel."), more: tr("When on, quitting eNGF with Command Q or with Quit eNGF in the menu bar panel asks you to confirm first. When off, eNGF quits at once."))
            Toggle(tr("Open Network Monitor with ⌃⌥⌘M from any application"), isOn: model.setting(\.monitorShortcut))
                .infoHelp(tr("Open the Network Monitor with Control Option Command M while any application is in front. Needs no permission, eNGF registers only this key combination and does not watch the keyboard. Off by default."), more: tr("Registers the key combination Control Option Command M so that the Network Monitor opens from any application. It needs no permission: eNGF registers only this one combination and does not watch the keyboard. Off by default."))
            Picker(tr("Network Monitor history"), selection: model.setting(\.monitorActivityStyle)) {
                ForEach(MonitorActivityStyle.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .infoHelp(tr("Draw the History column as the last minute, or as a meter of the current rate."), more: tr("Chooses what the History column of the Network Monitor shows for each connection: bars for the last minute, or a meter of the current rate, upload above download. The column starts hidden; show it from the menu of the table header."))
            Picker(tr("Appearance"), selection: model.setting(\.appearance)) {
                Text(tr("System")).tag(AppearanceChoice.system)
                Text(tr("Light")).tag(AppearanceChoice.light)
                Text(tr("Dark")).tag(AppearanceChoice.dark)
            }
            .infoHelp(tr("Use the light or dark look, or follow the system setting."), more: tr("System follows the appearance chosen in macOS. Light and Dark keep eNGF in that look whatever macOS uses."))
            .pickerStyle(.segmented)
            Picker(tr("Speeds"), selection: model.setting(\.ratesInBits)) {
                Text(tr("Bytes")).tag(false)
                Text(tr("Bits")).tag(true)
            }
            .infoHelp(tr("Show traffic speeds in bytes or in bits per second."), more: tr("Chooses the unit of every traffic speed eNGF shows, such as in the Network Monitor and the menu bar. Bytes shows bytes per second and Bits shows bits per second."))
            .pickerStyle(.segmented)
        }
        .settingsAnchor("App")
    }

    private func restart() {
        Task {
            await model.flushPersistence()
            do { try Relaunch.now() } catch { model.fail(tr("eNGF could not restart"), error.localizedDescription) }
        }
    }
}

private struct SettingsLockSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            if model.managedLocksSettings { ManagedNotice() }
            Toggle(tr("Require authentication to change settings"), isOn: Binding(
                get: { model.settings.settingsEditingProtected || model.managedLocksSettings },
                set: { on in model.updateSettingsFromWindow { $0.settingsEditingProtected = on } }))
                .disabled(model.managedLocksSettings)
                .infoHelp(tr("Ask for Touch ID or your password before settings and rules can be changed."), more: tr("When on, changing settings or rules asks for Touch ID or your password first. Reading them stays possible while locked unless you also turn on hiding rules and activity. The lock engages again as set below."))
            Toggle(tr("Ignore remote and synthetic clicks on alerts and settings"), isOn: Binding(
                get: { model.settings.ignoreSyntheticInput },
                set: { on in model.updateSettingsFromWindow { $0.ignoreSyntheticInput = on } }))
                    .infoHelp(tr("Refuse clicks and key presses that other programs post on alerts and settings. Off by default."), more: tr("Refuses clicks and key presses that another program posts to eNGF on alerts and settings, so that only real input from you answers an alert or changes a setting. Off by default."))
            if model.settings.settingsEditingProtected || model.managedLocksSettings {
                Toggle(tr("Also hide rules and activity"), isOn: model.setting(\.lockHidesContent))
                    .infoHelp(tr("While locked, also hide the rules and activity. One unlock then serves the whole app until it locks again."), more: tr("While the settings are locked, the rules and the activity are hidden too. One unlock then serves the whole app until it locks again. Shown only while authentication for changes is required."))
                Picker(tr("Lock again after"), selection: model.setting(\.lockAfterMinutes)) {
                    Text(tr("Never##choice")).tag(0)
                    ForEach([1, 5, 15, 60], id: \.self) { Text(tr("\($0) minutes")).tag($0) }
                }
                    .infoHelp(tr("Lock again this long after unlocking. Never keeps it unlocked until you lock it by hand or the screen locks."), more: tr("How long the settings stay unlocked after you authenticate: 1, 5, 15 or 60 minutes. Never keeps them unlocked until you lock them with Lock Now or the screen locks."))
                LabeledContent(tr("Settings lock")) {
                    Button(tr("Lock Now")) { model.lockSettings() }
                        .help(tr("Lock the settings now"))
                }
                .help(tr("Lock the settings and rules now, so that changing them asks for Touch ID or your password again. Available while authentication for changes is required."))
                LabeledContent(tr("Failed unlock attempts")) {
                    Text(TamperText.failedUnlocks(model.failedUnlocks))
                        .foregroundStyle(model.failedUnlocks.count > 0 ? Theme.attention : .secondary)
                }
                .help(tr("Wrong passwords and fingerprints that did not match since the last successful unlock. Each attempt is also written to the audit log."))
            }
        } header: {
            Text(tr("Settings Lock"))
        }
        .settingsAnchor("Settings Lock")
    }
}

private struct UpdatesSection: View {
    let updater: any SoftwareUpdater

    private var lastChecked: String {
        guard let date = updater.lastUpdateCheckDate else { return tr("Never checked") }
        return tr("Last checked \(date.formatted(.relative(presentation: .named)))")
    }

    var body: some View {
        Section {
            Toggle(tr("Check for updates automatically"), isOn: Binding(
                get: { updater.automaticallyChecksForUpdates }, set: { on in updater.automaticallyChecksForUpdates = on }))
                .infoHelp(tr("Check the update feed named in the build now and then. A build that names no feed makes no update check."), more: tr("eNGF asks the update feed named in the build whether a newer version exists, now and then. This connects to that feed. A build that names no feed makes no update check at all."))
            Toggle(tr("Download updates automatically"), isOn: Binding(
                get: { updater.automaticallyDownloadsUpdates }, set: { on in updater.automaticallyDownloadsUpdates = on }))
                .disabled(!updater.automaticallyChecksForUpdates)
                .infoHelp(tr("Download a new version in the background. It is installed when you quit eNGF or press Install and Restart."), more: tr("Downloads a new version in the background once a check finds it. It is installed when you quit eNGF or press Install and Restart here. eNGF never restarts by itself."))
            if updater.hasBetaVersions {
                Toggle(tr("Get beta versions"), isOn: Binding(
                    get: { updater.receivesBetaVersions }, set: { on in updater.receivesBetaVersions = on }))
                    .infoHelp(tr("Also offer test versions, which are tried less than a release. For this Mac only."), more: tr("Also offers test versions, which are tried less than a release and may have faults. eNGF then checks every hour, in a list kept at GitHub. When you turn this off, the beta stays installed until a newer release comes out. This choice is for this Mac only."))
            }
            if let version = updater.readyVersion {
                LabeledContent(tr("Version \(version) is ready")) {
                    Button(tr("Install and Restart"), action: updater.installReadyUpdate)
                        .help(tr("Quit eNGF, install the new version and open it again"))
                }
            }
            LabeledContent {
                Button(tr("Check Now"), action: updater.checkForUpdates)
                    .disabled(!updater.canCheckForUpdates)
                    .help(tr("Ask the update feed whether a newer version exists"))
            } label: {
                Text(tr("Software update"))
                Text(lastChecked)
            }
            .help(tr("Check the update feed named in the build for a newer version now. This connects to that feed. A build that names no feed cannot check."))
        } header: {
            Text(tr("Updates"))
        }
        .settingsAnchor("Updates")
    }
}

struct AboutSection: View {
    @Environment(AppModel.self) private var model
    @Binding var isLegalNoticeShown: Bool

    static func versionText(short: String?, build: String?) -> String {
        if let short, let build, short != build { return tr("Version \(short) (\(build))") }
        if let short { return tr("Version \(short)") }
        if let build { return tr("Build \(build)") }
        return tr("Development build")
    }

    var body: some View {
        Section(tr("About")) {
            let info = Bundle.main.infoDictionary
            HStack(spacing: Theme.Spacing.l) {
                ENGFAppIcon(size: 56)
                VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                    Text(tr("eNGF")).font(.title3.weight(.semibold))
                    Text(tr("Endpoint Next-Generation Firewall for macOS")).foregroundStyle(.secondary)
                    Text(Self.versionText(short: info?["CFBundleShortVersionString"] as? String, build: info?["CFBundleVersion"] as? String))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .tabularNumbers()
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, Theme.Spacing.xs)
            .accessibilityElement(children: .combine)
            Text(tr("eNGF is a hobby project and completely free. A coffee is a thank you for the work, never a condition."))
                .foregroundStyle(.secondary)
            HStack(spacing: Theme.Spacing.l) {
                if let url = ReportDestinations.main.donateURL {
                    Link(tr("Buy a Coffee"), destination: url)
                        .help(tr("Open the donation page in your browser. No feature depends on it."))
                }
                Button(tr("Legal Notice…")) { isLegalNoticeShown = true }
                    .help(tr("Show the legal notice"))
                Button(tr("Report a Problem…")) {
                    model.isProblemReportShown = true
                    model.windowOpener?()
                }
                    .help(tr("Show the diagnostics, with names, addresses and hosts removed. Nothing is sent: you submit the GitHub issue in your browser."))
            }
        }
        .settingsAnchor("About")
    }
}
