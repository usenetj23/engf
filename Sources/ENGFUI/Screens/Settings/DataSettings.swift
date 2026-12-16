import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

struct DataSettings: View {
    @Environment(AppModel.self) private var model

    @State private var notice: SettingsNotice?
    @State private var confirmClearHistory = false
    @State private var pendingImport: Data?
    @State private var pendingRestore: SettingsBackup?
    @State private var keyedTask: KeyedBackupTask?
    @State private var pendingKeyed: KeyedBackup?
    @State private var showsHistory = false

    var body: some View {
        Form {
            Section("History") {
                Picker("Keep connection history for", selection: model.setting(\.historyRetentionDays)) {
                    ForEach(retentionOptions, id: \.self) { Text(Self.retentionTitle($0)).tag($0) }
                }
                    .infoHelp("How long recorded connections and traffic statistics are kept.", more: "Recorded connections and traffic statistics older than this are removed. Choose from 7 days up to 1 year. Rules, profiles and blocklists are not affected.")
                LabeledContent("Clear recorded connections and traffic") {
                    Button("Clear History…", role: .destructive) { confirmClearHistory = true }
                        .help("Delete the recorded connections and traffic statistics and reset the match counts of your rules. Rules, profiles and blocklists are kept.")
                }
                .help("Delete the recorded connections and traffic statistics and reset the match counts of your rules. Rules, profiles and blocklists are kept. Asks for confirmation first.")
                LabeledContent("Data folder") {
                    Button("Reveal in Finder") { revealDataFolder() }
                        .help("Show the eNGF database in Finder")
                }
                .help("Where eNGF keeps its database on this Mac. Nothing is sent anywhere from here.")
            }
            .settingsAnchor("History")
            EvidenceSection()
            ForwardingSection()
            ManagementSection()
            Section("Monitoring") {
                Toggle("Look up host names for addresses", isOn: model.setting(\.resolveHostNames))
                    .infoHelp("Look up the host name of each new remote address with a reverse DNS query to your DNS server. Monitoring-only mode sees addresses, not names. Off by default.", more: "For each new remote address, eNGF asks your DNS server for its host name with a reverse DNS query. This sends the address to that server. Monitoring-only mode sees addresses, not names. Off by default.")
                Toggle("Look up ports at SANS ISC", isOn: model.setting(\.lookUpPorts))
                    .infoHelp("Allow Look Up Port to ask the SANS Internet Storm Center (isc.sans.edu) about a port. It receives the port number and nothing else, only when you click. Off by default.", more: "Allows the Look Up Port action to ask the SANS Internet Storm Center (isc.sans.edu) about a port. It receives the port number and nothing else, and only when you click. Off by default.")
                Toggle("Update subscribed blocklists automatically", isOn: model.setting(\.autoUpdateBlocklists))
                    .infoHelp("Download subscribed blocklists again when their refresh interval passes, from each list's own address. On by default.", more: "Subscribed blocklists are downloaded again when their refresh interval passes, from each list's own address. With this off, they update only when you update them. On by default.")
                Toggle("Review blocklist updates before they take effect", isOn: model.setting(\.reviewBlocklistUpdates))
                    .infoHelp("Keep a downloaded update of a subscribed blocklist aside until you apply it in Blocklists.", more: "A downloaded update of a subscribed blocklist is kept aside until you apply it in Blocklists. The review shows the entries added and removed and the connections of the last 30 days that would newly be blocked. Hold drops the update and keeps the current list. Off by default.")
                ForEach(model.settings.hiddenApps) { app in
                    LabeledContent("Connections hidden: \(app.name)") {
                        Button("Show") { model.showConnections(of: app.id) }
                            .help("Show the connections of this application again")
                    }
                    .help("The connections of this application were hidden from the monitor and the log. Show brings them back.")
                }
            }
            .settingsAnchor("Monitoring")
            Section {
                LabeledContent("\(model.rules.count) \(model.rules.count == 1 ? "rule" : "rules") in \(model.groups.count) \(model.groups.count == 1 ? "group" : "groups")") {
                    HStack {
                        Button("Export…") { exportRules() }
                            .help("Save all rules and groups to a JSON file")
                        Button("Import…") { chooseImportFile() }
                            .help("Read rules from an eNGF JSON file. You choose whether to merge or replace.")
                        Button("Import from OpenSnitch…") { chooseOpenSnitchFiles() }
                            .help("Read OpenSnitch rule files. The rules are added unapproved.")
                    }
                }
                .help("Export saves all rules and groups to a JSON file, Import reads such a file and asks whether to merge or replace, and Import from OpenSnitch adds its rules unapproved. Files are read and written on this Mac only.")
                Toggle("Mark rules created from alerts as unapproved", isOn: model.setting(\.markAutoRulesUnapproved))
                    .infoHelp("Rules made from an alert answer wait in the review queue. Rules you make in the editor are always approved.", more: "Rules created by answering an alert wait in the review queue until you approve them. Rules you make in the editor are always approved.")
                Toggle("Encrypt the filter’s saved configuration", isOn: model.setting(\.encryptSavedConfiguration))
                    .infoHelp("Encrypt the copy of the configuration that the filter extension saves, so rules apply with the app closed. On by default.", more: "The filter extension keeps a saved copy of its configuration so that rules apply with the app closed. This setting encrypts that copy. On by default.")
            } header: {
                Text("Rules")
            }
            .settingsAnchor("Rules")
            RuleSyncSection()
            ReportsSection()
            Section("Backup") {
                LabeledContent("All settings, without history and keys") {
                    HStack {
                        Button("Back Up…") { backUp() }
                            .help("Save all settings, rules, profiles and blocklists to a file, without history and keys")
                        Button("Restore…") { chooseBackup() }
                            .help("Replace your rules, profiles, blocklists and settings with those of a backup file, then restart eNGF. A copy of what you have now is saved first.")
                    }
                }
                .help("Back Up saves rules, profiles, blocklists and settings to a file, without history and keys. Restore replaces them from such a file and restarts eNGF. Files are read and written on this Mac only.")
                LabeledContent("All settings with service keys, encrypted") {
                    Button("Back Up with Keys…") { backUpWithKeys() }
                        .help("Save the same as Back Up plus the API keys of the services and blocklist feeds, encrypted with a password you choose. Restore opens it.")
                }
                .help("The file is encrypted with AES-256 and a key made from your password. Without the password nobody can read it, eNGF included.")
                LabeledContent("Named copies of the setup") {
                    Button("Snapshots…") { showsHistory = true }
                        .help("Save the setup under a name, compare a snapshot or an automatic version with what you have now, and restore all of it or one rule. At most \(ConfigurationSnapshots.limit) snapshots are kept; the oldest is removed first. A version is saved by itself after changes; at most \(ConfigurationVersions.retention.count) are kept, none older than \(Int((ConfigurationVersions.retention.maxAge ?? 0) / 86_400)) days except the newest \(ConfigurationVersions.retention.minimumKept).")
                }
                .help("Snapshots are kept on this Mac, next to the database. One is saved automatically before a restore or an import.")
                Toggle("Keep a copy of each of the last 7 days", isOn: model.setting(\.keepDailyBackups))
                    .infoHelp("Write a backup of the setup once a day, next to the database. On by default.", more: "Once a day, eNGF writes a backup of the setup next to the database and keeps the last 7 days. On by default.")
                if let folder = model.dailyBackupsFolder {
                    LabeledContent("Daily copies") {
                        Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([folder]) }
                            .help("Show the daily copies in Finder")
                    }
                    .help("The folder next to the database where the daily backups of the setup are kept. Written only while the daily copy setting is on.")
                }
            }
            .settingsAnchor("Backup")
        }
        .formStyle(.grouped)
        .settingsNotice($notice)
        .sheet(isPresented: $showsHistory) { ConfigurationHistorySheet() }
        .confirmationDialog("Clear all history?", isPresented: $confirmClearHistory, titleVisibility: .visible) {
            Button("Clear History", role: .destructive) { model.clearHistory() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This deletes the recorded connections and traffic statistics, and resets the match counts of your rules. Rules, profiles and blocklists are kept. This can’t be undone.")
        }
        .confirmationDialog("Restore this backup?", isPresented: Binding(get: { pendingRestore != nil }, set: { if !$0 { pendingRestore = nil } }),
                            titleVisibility: .visible, presenting: pendingRestore) { backup in
            Button("Restore and Restart eNGF", role: .destructive) { restore(backup) }
            Button("Cancel", role: .cancel) { pendingRestore = nil }
        } message: { backup in
            Text("It was made on \(backup.createdAt.formatted(date: .abbreviated, time: .shortened)) and holds \(backup.rules.count) rules and \(backup.blocklists.count) blocklists. Your rules, profiles, blocklists and settings are replaced. History, keys, services, permissions and the filter mode of this Mac stay. A copy of what you have now is saved in the data folder.")
        }
        .sheet(item: $keyedTask) { task in KeyedBackupSheet(task: task) { pendingKeyed = $0 } }
        .confirmationDialog("Restore this backup with keys?", isPresented: Binding(get: { pendingKeyed != nil }, set: { if !$0 { pendingKeyed = nil } }),
                            titleVisibility: .visible, presenting: pendingKeyed) { keyed in
            Button("Restore Everything", role: .destructive) { restoreKeyed(keyed, takingEverything: true) }
            Button("Restore Without Services") { restoreKeyed(keyed, takingEverything: false) }
            Button("Cancel", role: .cancel) { pendingKeyed = nil }
        } message: { keyed in
            Text("It was made on \(keyed.backup.createdAt.formatted(date: .abbreviated, time: .shortened)) and holds \(keyed.backup.rules.count) rules and \(keyed.backup.blocklists.count) blocklists. Your rules, profiles, blocklists and settings are replaced and eNGF restarts."
                 + " Restore Everything also takes all settings of the other Mac" + (keyed.services.isEmpty ? "." : " and these services: \(keyed.services.joined(separator: ", ")).")
                 + OnboardingSheet.opensUp(model.settings.loweredProtection(by: keyed.backup.settings)))
        }
        .confirmationDialog("Import rules", isPresented: Binding(get: { pendingImport != nil }, set: { if !$0 { pendingImport = nil } }), titleVisibility: .visible) {
            Button("Merge with My Rules") { runImport(.merge) }
            Button("Replace All Rules", role: .destructive) { runImport(.replace) }
            Button("Cancel", role: .cancel) { pendingImport = nil }
        } message: {
            Text("Merge adds the rules and groups that are not there yet and keeps everything else. Replace deletes your current rules and groups first. This can’t be undone.")
        }
    }


    private var retentionOptions: [Int] {
        let base = [7, 30, 90, 180, 365]
        let current = model.settings.historyRetentionDays
        return base.contains(current) ? base : (base + [current]).sorted()
    }

    private static func retentionTitle(_ days: Int) -> String {
        switch days {
        case 365: "1 year"
        case 180: "6 months"
        default: "\(days) \(days == 1 ? "day" : "days")"
        }
    }

    private func revealDataFolder() {
        let file = Store.defaultURL()
        let folder = file.deletingLastPathComponent()
        if FileManager.default.fileExists(atPath: file.path) {
            NSWorkspace.shared.activateFileViewerSelecting([file])
        } else if FileManager.default.fileExists(atPath: folder.path) {
            NSWorkspace.shared.open(folder)
        } else {
            notice = SettingsNotice(title: "Nothing to reveal yet", message: "eNGF has not saved any data on this Mac yet.")
        }
    }


    private func backUp() {
        let panel = NSSavePanel()
        panel.title = "Back Up Settings"
        panel.nameFieldStringValue = "eNGF Backup.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task {
            do {
                try await model.backupData().write(to: url, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            } catch {
                notice = SettingsNotice(title: "Couldn’t back up the settings", message: error.localizedDescription)
            }
        }
    }

    private func chooseBackup() {
        let panel = NSOpenPanel()
        panel.title = "Restore a Backup"
        panel.allowedContentTypes = [.json, KeyedBackupTask.contentType]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            if KeyedBackupFile.isKeyedBackup(data) { keyedTask = .open(data); return }
            pendingRestore = try SettingsBackup.decode(data)
        } catch { notice = SettingsNotice(title: "Couldn’t read the backup", message: error.localizedDescription) }
    }

    private func backUpWithKeys() {
        let panel = NSSavePanel()
        panel.title = "Back Up with Keys"
        panel.nameFieldStringValue = "eNGF Backup with Keys.\(KeyedBackupFile.fileExtension)"
        panel.allowedContentTypes = [KeyedBackupTask.contentType]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        keyedTask = .backUp(url)
    }

    private func restoreKeyed(_ keyed: KeyedBackup, takingEverything: Bool) {
        pendingKeyed = nil
        Task {
            do {
                let refused = try await model.restoreKeyedBackup(keyed, takingEverything: takingEverything)
                guard model.persistenceClosed else { return }
                try Relaunch.now(noting: refused)
            } catch {
                notice = SettingsNotice(title: "Couldn’t restore the backup",
                                        message: model.persistenceClosed ? "It is restored. Quit eNGF and open it again." : "Nothing was changed. \(error.localizedDescription)")
            }
        }
    }

    private func restore(_ backup: SettingsBackup) {
        pendingRestore = nil
        Task {
            do {
                try await model.restoreBackup(backup)
                guard model.persistenceClosed else { return }
                try Relaunch.now()
            } catch {
                notice = SettingsNotice(title: "Couldn’t restore the backup",
                                        message: model.persistenceClosed ? "It is restored. Quit eNGF and open it again." : "Nothing was changed. \(error.localizedDescription)")
            }
        }
    }


    private func exportRules() {
        let panel = NSSavePanel()
        panel.title = "Export Rules"
        panel.nameFieldStringValue = "eNGF Rules.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try model.exportRulesJSON().write(to: url, options: .atomic)
        } catch {
            notice = SettingsNotice(title: "Couldn’t export the rules", message: error.localizedDescription)
        }
    }

    private func chooseImportFile() {
        let panel = NSOpenPanel()
        panel.title = "Import Rules"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { pendingImport = try Data(contentsOf: url) }
        catch { notice = SettingsNotice(title: "Couldn’t read the file", message: error.localizedDescription) }
    }

    private func chooseOpenSnitchFiles() {
        let panel = NSOpenPanel()
        panel.title = "Import OpenSnitch Rules"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK else { return }
        let documents = panel.urls.compactMap { try? Data(contentsOf: $0) }
        let s = model.importOpenSnitchRules(from: documents)
        var text = "Added \(s.added) \(s.added == 1 ? "rule" : "rules") to \(AppModel.openSnitchGroupName), unapproved until you look at them."
        if s.duplicates > 0 { text += " \(s.duplicates) you already have." }
        if !s.skipped.isEmpty {
            text += " Not imported (\(s.skipped.count)): " + s.skipped.prefix(5).map { "\($0.name), \($0.reason)" }.joined(separator: "; ")
            if s.skipped.count > 5 { text += "; and \(s.skipped.count - 5) more" }
            text += "."
        }
        notice = SettingsNotice(title: "Import finished", message: text)
    }

    private func runImport(_ mode: RulesImportMode) {
        guard let data = pendingImport else { return }
        pendingImport = nil
        Task {
            try? await model.saveSnapshot(name: "Before import")
            do {
                let s = try model.importRules(from: data, mode: mode)
                var text = "Added \(s.addedRules) \(s.addedRules == 1 ? "rule" : "rules")"
                if s.addedGroups > 0 { text += " and \(s.addedGroups) \(s.addedGroups == 1 ? "group" : "groups")" }
                text += "."
                if s.skippedRules > 0 { text += " Skipped \(s.skippedRules) that you already have." }
                if let note = s.evaluationNote { text += " " + note }
                notice = SettingsNotice(title: "Import finished", message: text)
            } catch {
                notice = SettingsNotice(title: "Couldn’t import the rules", message: "Nothing was changed. \(error.localizedDescription)")
            }
        }
    }
}

private struct ForwardingSection: View {
    @Environment(AppModel.self) private var model
    @State private var serverDraft: String?
    @State private var check: AuditLog.Check?
    @FocusState private var isEditing: Bool

    var body: some View {
        Section("Forwarding and Audit") {
            TextField("Syslog server", text: Binding(get: { serverDraft ?? model.settings.syslogTarget }, set: { serverDraft = $0 }),
                      prompt: Text(model.settings.syslogTransport == .tls ? "host:6514" : "host:514"))
                .focused($isEditing)
                .onSubmit(commit)
                .onChange(of: isEditing) { if !isEditing { commit() } }
                .onDisappear(perform: commit)
                .infoHelp("Send each new finding to this syslog server, as host or host:port. Empty sends nothing. Off by default.", more: "Each new finding is sent to this syslog server. Write it as host or host:port; without a port it is 514, or 6514 for TLS. Empty sends nothing, which is the default. UDP and TCP are unencrypted: use them only on a network you trust.")
            SyslogTransportRows()
            Picker("Syslog format", selection: model.setting(\.syslogFormat)) {
                ForEach(SyslogFormat.allCases, id: \.self) { Text($0.title).tag($0) }
            }
                .infoHelp("The message format of findings sent to the syslog server", more: "Chooses the message format of findings sent to the syslog server. It has an effect only while a syslog server is set.")
            Toggle("Send audit log to syslog", isOn: model.setting(\.syslogAuditRecords))
                .infoHelp("Also send each audit log entry to the syslog server, with its sequence number and chain hashes, so the server sees entries that are missing or changed. Off by default.",
                          more: "Each audit log entry is also sent to the syslog server, in the format chosen above, with its sequence number, the hash of the entry before it and its own hash. A server that keeps them sees a sequence that skips or goes back, and an entry changed on this Mac no longer matches the hash it received. Entries written while this was off are sent when it is turned on again, at most the newest 100; older ones show as a gap. With UDP, or with TCP and TLS while the server is unreachable for long, entries can be lost, and the server sees that gap too. Entries name rules, settings and findings, so use TLS unless the network is yours.")
            LabeledContent("Audit log") {
                HStack(spacing: Theme.Spacing.s) {
                    switch check {
                    case .intact(let entries): Text("\(entries) entries, chain intact").foregroundStyle(Theme.allowed)
                    case .broken(let entry): Text("Changed at entry \(entry)").foregroundStyle(Theme.attention)
                    case nil: Text("Not verified").foregroundStyle(.secondary)
                    }
                    Button("Verify") { check = model.auditLog?.verify() }.disabled(model.auditLog == nil)
                        .help("Check that the entries of the audit log have not been changed")
                }
            }
            .help("An append-only local record of security relevant events in which each entry carries the hash of the one before it. Verify detects an earlier entry that was edited or removed, but not entries cut off the end.")
        }
        .settingsAnchor("Forwarding and Audit")
    }

    private func commit() {
        guard let draft = serverDraft else { return }
        serverDraft = nil
        model.updateSettingsFromWindow { $0.syslogTarget = draft.trimmingCharacters(in: .whitespaces) }
    }
}

private struct ManagementSection: View {
    @Environment(AppModel.self) private var model
    @State private var report: String?

    var body: some View {
        Section("Command Line and Profiles") {
            Toggle("Allow engfctl to read and block", isOn: model.setting(\.commandLineEnabled))
                .infoHelp("Let the engfctl command line tool talk to the running app to read and block. Off by default.", more: "Lets the engfctl command line tool talk to the running app to read and to block. Off by default. The next switch widens what engfctl may do.")
            if model.settings.commandLineEnabled {
                Toggle("engfctl may change protection and read history", isOn: model.setting(\.commandLineMayChange))
                    .infoHelp("Let engfctl also switch profiles and rule groups and read the history. Off by default.", more: "Lets engfctl also switch profiles and rule groups and read the history. Shown only while engfctl access is on. Off by default.")
            }
            Toggle("Shortcuts may lower protection", isOn: model.setting(\.shortcutsMayLowerProtection))
                .infoHelp("Off, a Shortcuts action can only tighten protection. Off by default.", more: "When off, a Shortcuts action can only tighten protection. When on, a Shortcuts action may also lower it. Off by default.")
            Toggle("Shortcuts may read connections", isOn: model.setting(\.shortcutsMayReadConnections))
                .infoHelp("Off, a Shortcuts action learns only the status, never connections or statistics. Off by default.", more: "When off, a Shortcuts action learns only the status, never connections or statistics. When on, it may read them too. Off by default.")
            Toggle("Share status with desktop widgets", isOn: model.setting(\.widgetsEnabled))
                .infoHelp("Write a small status file for the eNGF widgets: filter status, mode, rates, the denied count, the five busiest applications and the latest critical finding. No host names. Off removes the file.", more: "Writes a small status file in a folder shared with the eNGF widgets, at most every 30 seconds: the filter status, mode, Lockdown, the profile, traffic rates, the number of denied connections in 24 hours, the five busiest applications and the title and time of the latest critical finding. It holds no host names or addresses and is hidden while the settings lock hides content. Turning this off removes the file and the widgets show Open eNGF.")
            LabeledContent("Configuration profile") {
                HStack(spacing: Theme.Spacing.s) {
                    Button("Export…", action: exportProfile)
                        .help("Save the eNGF policy (blocklist subscriptions, blocked DNS names, operating mode and lockdown for critical findings) as a configuration profile file for another Mac")
                    Button("Install from File…", action: installProfile)
                        .help("Apply the policy of an eNGF configuration profile file. It only tightens protection: it subscribes to its blocklists (which downloads them), adds blocked DNS names, switches to a stricter mode and turns on lockdown for critical findings, and never removes anything")
                }
            }
            .help("Export writes the eNGF policy as a configuration profile file for another Mac, and Install from File applies the policy of such a file, which can only tighten protection. Files are read and written on this Mac only, except that subscribed blocklists are downloaded.")
        }
        .settingsAnchor("Command Line and Profiles")
        .alert("Configuration Profile", isPresented: Binding(get: { report != nil }, set: { if !$0 { report = nil } })) {
            Button("OK") { report = nil }
        } message: {
            Text(report ?? "")
        }
    }

    private func exportProfile() {
        let panel = NSSavePanel()
        panel.title = "Export Configuration Profile"
        panel.nameFieldStringValue = "eNGF Policy.mobileconfig"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try model.managementPolicy.profile().write(to: url, options: .atomic)
        } catch {
            report = error.localizedDescription
        }
    }

    private func installProfile() {
        let panel = NSOpenPanel()
        panel.title = "Install a Configuration Profile"
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let read = try ManagementPolicy.read(Data(contentsOf: url))
            Task {
                let done = await model.applyPolicy(read.policy)
                let skipped = read.ignored.isEmpty ? [] : ["Ignored: " + read.ignored.joined(separator: ", ")]
                let lines = done + skipped
                report = lines.isEmpty ? "Nothing to change" : lines.joined(separator: "\n")
            }
        } catch {
            report = "This file is not an eNGF configuration profile."
        }
    }
}
