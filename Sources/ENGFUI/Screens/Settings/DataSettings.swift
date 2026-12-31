import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

struct DataSettings: View {
    var body: some View {
        Form {
            HistorySection()
            EvidenceSection()
            ForwardingSection()
            ManagementSection()
            ManagedSection()
            MonitoringSection()
            RulesTransferSection()
            RuleSyncSection()
            ReportsSection()
            BackupSection()
        }
        .formStyle(.grouped)
    }
}

private struct HistorySection: View {
    @Environment(AppModel.self) private var model
    @State private var notice: SettingsNotice?
    @State private var confirmsClearing = false

    var body: some View {
        Section {
            Picker(tr("Keep connection history for"), selection: model.setting(\.historyRetentionDays)) {
                ForEach(HistoryRetention.choices(keeping: model.settings.historyRetentionDays), id: \.self) { days in
                    Text(HistoryRetention.title(days)).tag(days)
                }
            }
            .infoHelp(tr("How long recorded connections and traffic statistics are kept."), more: tr("Recorded connections and traffic statistics older than this are removed. Choose from 7 days up to 1 year. Rules, profiles and blocklists are not affected."))
            LabeledContent(tr("Clear recorded connections and traffic")) {
                Button(tr("Clear History…"), role: .destructive) { confirmsClearing = true }
                    .help(tr("Delete the recorded connections and traffic statistics and reset the match counts of your rules. Rules, profiles and blocklists are kept."))
            }
            .help(tr("Delete the recorded connections and traffic statistics and reset the match counts of your rules. Rules, profiles and blocklists are kept. Asks for confirmation first."))
            LabeledContent(tr("Data folder")) {
                Button(tr("Reveal in Finder"), action: revealDataFolder)
                    .help(tr("Show the eNGF database in Finder"))
            }
            .help(tr("Where eNGF keeps its database on this Mac. Nothing is sent anywhere from here."))
        } header: {
            Text(tr("History"))
        }
        .settingsAnchor("History")
        .settingsNotice($notice)
        .confirmationDialog(tr("Clear all history?"), isPresented: $confirmsClearing, titleVisibility: .visible) {
            Button(tr("Clear History"), role: .destructive, action: model.clearHistory)
            Button(tr("Cancel"), role: .cancel) {}
        } message: {
            Text(tr("This deletes the recorded connections and traffic statistics, and resets the match counts of your rules. Rules, profiles and blocklists are kept. This can’t be undone."))
        }
    }

    private func revealDataFolder() {
        switch DataFolderReveal(database: Store.defaultURL(), exists: { FileManager.default.fileExists(atPath: $0.path) }) {
        case .selectDatabase(let database): NSWorkspace.shared.activateFileViewerSelecting([database])
        case .openFolder(let folder): NSWorkspace.shared.open(folder)
        case .nothingSaved: notice = SettingsNotice(title: tr("Nothing to reveal yet"), message: tr("eNGF has not saved any data on this Mac yet."))
        }
    }
}

enum DataFolderReveal: Equatable {
    case selectDatabase(URL)
    case openFolder(URL)
    case nothingSaved

    init(database: URL, exists: (URL) -> Bool) {
        let folder = database.deletingLastPathComponent()
        if exists(database) {
            self = .selectDatabase(database)
        } else {
            self = exists(folder) ? .openFolder(folder) : .nothingSaved
        }
    }
}

enum HistoryRetention {
    static let standard = [7, 30, 90, 180, 365]

    static func choices(keeping current: Int) -> [Int] {
        standard.contains(current) ? standard : (standard + [current]).sorted()
    }

    static func title(_ days: Int) -> String {
        switch days {
        case 365: tr("1 year")
        case 180: tr("6 months")
        default: tr("\(days) days")
        }
    }
}

private struct MonitoringSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Toggle(tr("Look up host names for addresses"), isOn: model.setting(\.resolveHostNames))
                .infoHelp(tr("Look up the host name of each new remote address with a reverse DNS query to your DNS server. Monitoring-only mode sees addresses, not names. Off by default."), more: tr("For each new remote address, eNGF asks your DNS server for its host name with a reverse DNS query. This sends the address to that server. Monitoring-only mode sees addresses, not names. Off by default."))
            Toggle(tr("Look up ports at SANS ISC"), isOn: model.setting(\.lookUpPorts))
                .infoHelp(tr("Allow Look Up Port to ask the SANS Internet Storm Center (isc.sans.edu) about a port. It receives the port number and nothing else, only when you click. Off by default."), more: tr("Allows the Look Up Port action to ask the SANS Internet Storm Center (isc.sans.edu) about a port. It receives the port number and nothing else, and only when you click. Off by default."))
            Toggle(tr("Look up popularity at Tranco"), isOn: model.setting(\.lookUpPopularity))
                .infoHelp(tr("Allow Look Up at Tranco to ask tranco-list.eu how popular a domain is. It receives the one domain you picked and nothing else, only when you click. Off by default."), more: tr("With this on, Look Up at Tranco asks the Tranco list of popular sites (tranco-list.eu) where a domain ranks. It receives only the registrable domain you picked, without a key, and only when you click. A well-known site is a reason to trust a connection a little more; a missing rank does not make a site unsafe. Off by default."))
            Toggle(tr("Update subscribed blocklists automatically"), isOn: model.setting(\.autoUpdateBlocklists))
                .infoHelp(tr("Download subscribed blocklists again when their refresh interval passes, from each list's own address. On by default."), more: tr("Subscribed blocklists are downloaded again when their refresh interval passes, from each list's own address. With this off, they update only when you update them. On by default."))
            Toggle(tr("Review blocklist updates before they take effect"), isOn: model.setting(\.reviewBlocklistUpdates))
                .infoHelp(tr("Keep a downloaded update of a subscribed blocklist aside until you apply it in Blocklists."), more: tr("A downloaded update of a subscribed blocklist is kept aside until you apply it in Blocklists. The review shows the entries added and removed and the connections of the last 30 days that would newly be blocked. Hold drops the update and keeps the current list. Off by default."))
            ForEach(model.settings.hiddenApps) { app in
                LabeledContent(tr("Connections hidden: \(app.name)")) {
                    Button(tr("Show")) { model.showConnections(of: app.id) }
                        .help(tr("Show the connections of this application again"))
                }
                .help(tr("The connections of this application were hidden from the monitor and the log. Show brings them back."))
            }
        } header: {
            Text(tr("Monitoring"))
        }
        .settingsAnchor("Monitoring")
    }
}

private struct RulesTransferSection: View {
    @Environment(AppModel.self) private var model
    @State private var notice: SettingsNotice?
    @State private var pendingImport: Data?

    private var summary: String {
        let rules = model.rules.count, groups = model.groups.count
        return tr("\(rules) rules in \(groups) groups")
    }

    var body: some View {
        Section {
            LabeledContent(summary) {
                HStack {
                    Button(tr("Export…")) { exportRules() }
                        .help(tr("Save all rules and groups to a JSON file"))
                    Button(tr("Import…")) { chooseImportFile() }
                        .help(tr("Read rules from an eNGF JSON file. You choose whether to merge or replace."))
                    Button(tr("Import from OpenSnitch…")) { chooseOpenSnitchFiles() }
                        .help(tr("Read OpenSnitch rule files. The rules are added unapproved."))
                }
            }
            .help(tr("Export saves all rules and groups to a JSON file, Import reads such a file and asks whether to merge or replace, and Import from OpenSnitch adds its rules unapproved. Files are read and written on this Mac only."))
            Toggle(tr("Mark rules created from alerts as unapproved"), isOn: model.setting(\.markAutoRulesUnapproved))
                .infoHelp(tr("Rules made from an alert answer wait in the review queue. Rules you make in the editor are always approved."), more: tr("Rules created by answering an alert wait in the review queue until you approve them. Rules you make in the editor are always approved."))
            Toggle(tr("Encrypt the filter’s saved configuration"), isOn: model.setting(\.encryptSavedConfiguration))
                .infoHelp(tr("Encrypt the copy of the configuration that the filter extension saves, so rules apply with the app closed. On by default."), more: tr("The filter extension keeps a saved copy of its configuration so that rules apply with the app closed. This setting encrypts that copy. On by default."))
        } header: {
            Text(tr("Rules"))
        }
        .settingsAnchor("Rules")
        .settingsNotice($notice)
        .confirmationDialog(tr("Import rules"), isPresented: $pendingImport.isPresent(),
                            titleVisibility: .visible) {
            Button(tr("Merge with My Rules")) { runImport(.merge) }
            Button(tr("Replace All Rules"), role: .destructive) { runImport(.replace) }
            Button(tr("Cancel"), role: .cancel) { pendingImport = nil }
        } message: {
            Text(tr("Merge adds the rules and groups that are not there yet and keeps everything else. Replace deletes your current rules and groups first. This can’t be undone."))
        }
    }

    private func exportRules() {
        guard let url = SettingsFilePanels.saveLocation(title: tr("Export Rules"), name: "eNGF Rules.json", types: [.json]) else { return }
        notice = SettingsNotice.failure(tr("Couldn’t export the rules")) { try model.exportRulesJSON().write(to: url, options: .atomic) } ?? notice
    }

    private func chooseImportFile() {
        guard let url = SettingsFilePanels.chooseFile(title: tr("Import Rules"), types: [.json]) else { return }
        notice = SettingsNotice.failure(tr("Couldn’t read the file")) { pendingImport = try Data(contentsOf: url) } ?? notice
    }

    private func chooseOpenSnitchFiles() {
        let urls = SettingsFilePanels.chooseFiles(title: tr("Import OpenSnitch Rules"), types: [.json], several: true)
        guard !urls.isEmpty else { return }
        let read = urls.map { url in (url.lastPathComponent, try? Data(contentsOf: url)) }
        let summary = model.importOpenSnitchRules(from: read.compactMap(\.1))
        let unreadable = read.filter { $0.1 == nil }.map { tr("\($0.0), cannot be read") }
        let text = RulesImportText.openSnitch(added: summary.added, duplicates: summary.duplicates,
                                              skipped: unreadable + summary.skipped.map { "\($0.name), \($0.reason)" })
        notice = SettingsNotice(title: tr("Import finished"), message: text)
    }

    private func runImport(_ mode: RulesImportMode) {
        guard let data = pendingImport else { return }
        pendingImport = nil
        Task {
            do {
                let (result, snapshotProblem) = try await model.importRulesAfterSnapshot(from: data, mode: mode)
                var text = RulesImportText.summary(addedRules: result.addedRules, addedGroups: result.addedGroups,
                                                   skippedRules: result.skippedRules, note: result.evaluationNote)
                if let snapshotProblem { text += " " + tr("No snapshot was saved before it (\(snapshotProblem)).") }
                notice = SettingsNotice(title: tr("Import finished"), message: text)
            } catch {
                notice = SettingsNotice(title: tr("Couldn’t import the rules"), message: tr("Nothing was changed. \(error.localizedDescription)"))
            }
        }
    }
}

enum RulesImportText {
    static func summary(addedRules: Int, addedGroups: Int, skippedRules: Int, note: String?) -> String {
        var sentences = [addedGroups > 0 ? tr("Added \(addedRules) rules and \(addedGroups) groups.") : tr("Added \(addedRules) rules.")]
        if skippedRules > 0 { sentences.append(tr("Skipped \(skippedRules) that you already have.")) }
        if let note { sentences.append(note) }
        return sentences.joined(separator: " ")
    }

    static func openSnitch(added: Int, duplicates: Int, skipped: [String]) -> String {
        var text = tr("Added \(added) rules to \(AppModel.openSnitchGroupName), unapproved until you look at them.")
        if duplicates > 0 { text += " " + tr("\(duplicates) you already have.") }
        guard !skipped.isEmpty else { return text }
        let named = skipped.prefix(5).joined(separator: "; ")
        return text + " " + (skipped.count > 5 ? tr("Not imported (\(skipped.count)): \(named); and \(skipped.count - 5) more.")
                                               : tr("Not imported (\(skipped.count)): \(named)."))
    }
}

private struct BackupSection: View {
    @Environment(AppModel.self) private var model
    @State private var notice: SettingsNotice?
    @State private var pendingRestore: SettingsBackup?
    @State private var keyedTask: KeyedBackupTask?
    @State private var pendingKeyed: KeyedBackup?
    @State private var showsHistory = false

    var body: some View {
        Section(tr("Backup")) {
            LabeledContent(tr("All settings, without history and keys")) {
                HStack {
                    Button(tr("Back Up…")) { backUp() }
                        .help(tr("Save all settings, rules, profiles and blocklists to a file, without history and keys"))
                    Button(tr("Restore…")) { chooseBackup() }
                        .help(tr("Replace your rules, profiles, blocklists and settings with those of a backup file, then restart eNGF. A copy of what you have now is saved first."))
                }
            }
            .help(tr("Back Up saves rules, profiles, blocklists and settings to a file, without history and keys. Restore replaces them from such a file and restarts eNGF. Files are read and written on this Mac only."))
            LabeledContent(tr("All settings with service keys, encrypted")) {
                Button(tr("Back Up with Keys…")) { backUpWithKeys() }
                    .help(tr("Save the same as Back Up plus the API keys of the services and blocklist feeds, encrypted with a password you choose. Restore opens it."))
            }
            .help(tr("The file is encrypted with AES-256 and a key made from your password. Without the password nobody can read it, eNGF included."))
            LabeledContent(tr("Named copies of the setup")) {
                Button(tr("Snapshots…")) { showsHistory = true }
                    .help(tr("Save the setup under a name, compare a snapshot or an automatic version with what you have now, and restore all of it or one rule. At most \(ConfigurationSnapshots.limit) snapshots are kept; the oldest is removed first. A version is saved by itself after changes; at most \(ConfigurationVersions.retention.count) are kept, none older than \(Int((ConfigurationVersions.retention.maxAge ?? 0) / 86_400)) days except the newest \(ConfigurationVersions.retention.minimumKept)."))
            }
            .help(tr("Snapshots are kept on this Mac, next to the database. One is saved automatically before a restore or an import."))
            Toggle(tr("Keep a copy of each of the last 7 days"), isOn: model.setting(\.keepDailyBackups))
                .infoHelp(tr("Write a backup of the setup once a day, next to the database. On by default."), more: tr("Once a day, eNGF writes a backup of the setup next to the database and keeps the last 7 days. On by default."))
            if let folder = model.dailyBackupsFolder {
                LabeledContent(tr("Daily copies")) {
                    Button(tr("Show in Finder")) { NSWorkspace.shared.activateFileViewerSelecting([folder]) }
                        .help(tr("Show the daily copies in Finder"))
                }
                .help(tr("The folder next to the database where the daily backups of the setup are kept. Written only while the daily copy setting is on."))
            }
        }
        .settingsAnchor("Backup")
        .settingsNotice($notice)
        .sheet(isPresented: $showsHistory) { ConfigurationHistorySheet() }
        .confirmationDialog(tr("Restore this backup?"), isPresented: $pendingRestore.isPresent(),
                            titleVisibility: .visible, presenting: pendingRestore) { backup in
            Button(tr("Restore and Restart eNGF"), role: .destructive) { restore(backup) }
            Button(tr("Cancel"), role: .cancel) { pendingRestore = nil }
        } message: { backup in
            Text(tr("It was made on \(backup.createdAt.formatted(date: .abbreviated, time: .shortened)) and holds \(backup.rules.count) rules and \(backup.blocklists.count) blocklists.")
                 + " " + tr("Your rules with their groups, order and lists of servers and ports, profiles, blocklists and settings are replaced. History, keys, services, permissions and the filter mode of this Mac stay, and protection that is on stays on. The file may turn more protection on. A copy of what you have now is saved in the data folder.")
                 + OnboardingSheet.opensUp(model.whatRestoreWeakens(backup, takingEverything: false), lead: tr("This also brings")))
        }
        .sheet(item: $keyedTask) { task in KeyedBackupSheet(task: task) { pendingKeyed = $0 } }
        .confirmationDialog(tr("Restore this backup with keys?"), isPresented: $pendingKeyed.isPresent(),
                            titleVisibility: .visible, presenting: pendingKeyed) { keyed in
            Button(tr("Restore Everything"), role: .destructive) { restoreKeyed(keyed, takingEverything: true) }
            Button(tr("Restore Without Services")) { restoreKeyed(keyed, takingEverything: false) }
            Button(tr("Cancel"), role: .cancel) { pendingKeyed = nil }
        } message: { keyed in
            Text(tr("It was made on \(keyed.backup.createdAt.formatted(date: .abbreviated, time: .shortened)) and holds \(keyed.backup.rules.count) rules and \(keyed.backup.blocklists.count) blocklists.")
                 + " " + tr("Your rules with their groups, order and lists of servers and ports, profiles, blocklists and settings are replaced and eNGF restarts.")
                 + " " + (keyed.services.isEmpty ? tr("Restore Everything also takes all settings of the other Mac.")
                                                 : tr("Restore Everything also takes all settings of the other Mac and these services: \(keyed.services.joined(separator: ", "))."))
                 + OnboardingSheet.opensUp(model.whatRestoreWeakens(keyed.backup, takingEverything: true)))
        }
    }

    private func backUp() {
        guard let url = SettingsFilePanels.saveLocation(title: tr("Back Up Settings"), name: "eNGF Backup.json", types: [.json]) else { return }
        Task {
            do {
                try await model.backupData().write(to: url, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            } catch {
                notice = SettingsNotice(title: tr("Couldn’t back up the settings"), message: error.localizedDescription)
            }
        }
    }

    private func chooseBackup() {
        guard let url = SettingsFilePanels.chooseFile(title: tr("Restore a Backup"), types: [.json, KeyedBackupTask.contentType]) else { return }
        notice = SettingsNotice.failure(tr("Couldn’t read the backup")) {
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            if KeyedBackupFile.isKeyedBackup(data) { keyedTask = .open(data) } else { pendingRestore = try SettingsBackup.decode(data) }
        } ?? notice
    }

    private func backUpWithKeys() {
        guard let url = SettingsFilePanels.saveLocation(title: tr("Back Up with Keys"), name: "eNGF Backup with Keys.\(KeyedBackupFile.fileExtension)",
                                                        types: [KeyedBackupTask.contentType]) else { return }
        keyedTask = .backUp(url)
    }

    private func restoreKeyed(_ keyed: KeyedBackup, takingEverything: Bool) {
        pendingKeyed = nil
        restoreAndRelaunch { try await model.restoreKeyedBackup(keyed, takingEverything: takingEverything) }
    }

    private func restore(_ backup: SettingsBackup) {
        pendingRestore = nil
        restoreAndRelaunch {
            try await model.restoreBackup(backup)
            return []
        }
    }

    private func restoreAndRelaunch(_ restore: @escaping () async throws -> [String]) {
        Task {
            do {
                let refused = try await restore()
                guard model.isRestored else { return }
                try Relaunch.now(noting: refused)
            } catch {
                notice = SettingsNotice(title: tr("Couldn’t restore the backup"),
                                        message: model.isRestored ? tr("It is restored. Quit eNGF and open it again.") : tr("Nothing was changed. \(error.localizedDescription)"))
            }
        }
    }
}
