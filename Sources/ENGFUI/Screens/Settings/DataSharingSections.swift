import SwiftUI
import ENGFCore

struct ForwardingSection: View {
    @Environment(AppModel.self) private var model
    @State private var serverDraft: String?
    @State private var check: AuditLog.Check?
    @FocusState private var isEditing: Bool

    var body: some View {
        Section(tr("Forwarding and Audit")) {
            TextField(tr("Syslog server"), text: Binding(get: { serverDraft ?? model.settings.syslogTarget }, set: { serverDraft = $0 }),
                      prompt: Text(model.settings.syslogTransport == .tls ? tr("host:6514") : tr("host:514")))
                .focused($isEditing)
                .onSubmit(commit)
                .onChange(of: isEditing) { if !isEditing { commit() } }
                .onDisappear(perform: commit)
                .infoHelp(tr("Send each new finding to this syslog server, as host or host:port. Empty sends nothing. Off by default."), more: tr("Each new finding is sent to this syslog server. Write it as host or host:port; without a port it is 514, or 6514 for TLS. Empty sends nothing, which is the default. UDP and TCP are unencrypted: use them only on a network you trust."))
            if model.features.syslog {
                SyslogTransportRows()
                Picker(tr("Syslog format"), selection: model.setting(\.syslogFormat)) {
                    ForEach(SyslogFormat.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                    .infoHelp(tr("The message format of findings sent to the syslog server"), more: tr("Chooses the message format of findings sent to the syslog server. It has an effect only while a syslog server is set."))
                Toggle(tr("Send audit log to syslog"), isOn: model.setting(\.syslogAuditRecords))
                    .infoHelp(tr("Also send each audit log entry to the syslog server, with its sequence number and chain hashes, so the server sees entries that are missing or changed. Off by default."),
                              more: tr("Each audit log entry is also sent to the syslog server, in the format chosen above, with its sequence number, the hash of the entry before it and its own hash. A server that keeps them sees a sequence that skips or goes back, and an entry changed on this Mac no longer matches the hash it received. Entries written while this was off are sent when it is turned on again, at most the newest 100; older ones show as a gap. With UDP, or with TCP and TLS while the server is unreachable for long, entries can be lost, and the server sees that gap too. Entries name rules, settings and findings, so use TLS unless the network is yours."))
            }
            LabeledContent(tr("Audit log")) {
                HStack(spacing: Theme.Spacing.s) {
                    switch check {
                    case .intact(let entries): Text(tr("\(entries) entries, chain intact")).foregroundStyle(Theme.allowed)
                    case .broken(let entry): Text(tr("Changed at entry \(entry)")).foregroundStyle(Theme.attention)
                    case nil: Text(tr("Not verified")).foregroundStyle(.secondary)
                    }
                    Button(tr("Verify")) { check = model.auditLog?.verify() }.disabled(model.auditLog == nil)
                        .help(tr("Check that the entries of the audit log have not been changed"))
                }
            }
            .help(tr("An append-only local record of security relevant events in which each entry carries the hash of the one before it. Verify detects an earlier entry that was edited or removed, but not entries cut off the end."))
        }
        .settingsAnchor("Forwarding and Audit")
    }

    private func commit() {
        guard let draft = serverDraft else { return }
        serverDraft = nil
        model.updateSettingsFromWindow { $0.syslogTarget = draft.trimmingCharacters(in: .whitespaces) }
    }
}

struct ManagementSection: View {
    @Environment(AppModel.self) private var model
    @State private var report: String?

    var body: some View {
        Section(tr("Command Line and Profiles")) {
            Toggle(tr("Allow engfctl to read and block"), isOn: model.setting(\.commandLineEnabled))
                .infoHelp(tr("Let the engfctl command line tool talk to the running app to read and block. Off by default."), more: tr("Lets the engfctl command line tool talk to the running app to read and to block. Off by default. The next switch widens what engfctl may do."))
            if model.settings.commandLineEnabled {
                Toggle(tr("engfctl may change protection and read history"), isOn: model.setting(\.commandLineMayChange))
                    .infoHelp(tr("Let engfctl also switch profiles and rule groups and read the history. Off by default."), more: tr("Lets engfctl also switch profiles and rule groups and read the history. Shown only while engfctl access is on. Off by default."))
                if model.settings.commandLineMayChange {
                    Toggle(tr("Ask before engfctl loosens protection"), isOn: model.setting(\.commandLineAsksFirst))
                        .infoHelp(tr("A change by engfctl that may loosen protection waits for your answer in eNGF. On by default."), more: tr("Any program of yours can call engfctl. When on, a change by engfctl that may loosen protection waits for your answer in eNGF: no answer within a minute, a locked screen or a closed eNGF is a no. Reading and changes that only tighten go on without a question. On by default."))
                }
                Toggle(tr("AI apps may read and ask for changes (MCP)"), isOn: model.setting(\.aiAppsMayAsk))
                    .infoHelp(tr("Let an AI app that starts engfctl mcp read rules, the connection log and findings, and propose changes. Off by default."), more: tr("Lets an AI app that starts engfctl mcp read rules, the connection log and findings, and propose changes. Every change waits for your answer in eNGF, given with a real click or key press on this Mac. What the AI app reads can go to its provider. Off by default."))
            }
            Toggle(tr("Shortcuts may lower protection"), isOn: model.setting(\.shortcutsMayLowerProtection))
                .infoHelp(tr("Off, a Shortcuts action can only tighten protection. Off by default."), more: tr("When off, a Shortcuts action can only tighten protection. When on, a Shortcuts action may also lower it. Off by default."))
            Toggle(tr("Shortcuts may read connections"), isOn: model.setting(\.shortcutsMayReadConnections))
                .infoHelp(tr("Off, a Shortcuts action learns only the status, never connections or statistics. Off by default."), more: tr("When off, a Shortcuts action learns only the status, never connections or statistics. When on, it may read them too. Off by default."))
            Toggle(tr("Share status with desktop widgets"), isOn: model.setting(\.widgetsEnabled))
                .infoHelp(tr("Write a small status file for the eNGF widgets: filter status, mode, rates, the denied count, the five busiest applications and the latest critical finding. No host names. Off removes the file."), more: tr("Writes a small status file in a folder shared with the eNGF widgets, at most every 30 seconds: the filter status, mode, Lockdown, the profile, traffic rates, the number of denied connections in 24 hours, the five busiest applications and the title and time of the latest critical finding. It holds no host names or addresses and is hidden while the settings lock hides content. Turning this off removes the file and the widgets show Open eNGF."))
            LabeledContent(tr("Configuration profile")) {
                HStack(spacing: Theme.Spacing.s) {
                    Button(tr("Export…"), action: exportProfile)
                        .help(tr("Save the eNGF policy (blocklist subscriptions, blocked DNS names, operating mode and lockdown for critical findings) as a configuration profile file for another Mac"))
                    Button(tr("Install from File…"), action: installProfile)
                        .help(tr("Apply the policy of an eNGF configuration profile file. It only tightens protection: it subscribes to its blocklists (which downloads them), adds blocked DNS names, switches to a stricter mode and turns on lockdown for critical findings, and never removes anything"))
                }
            }
            .help(tr("Export writes the eNGF policy as a configuration profile file for another Mac, and Install from File applies the policy of such a file, which can only tighten protection. Files are read and written on this Mac only, except that subscribed blocklists are downloaded."))
        }
        .settingsAnchor("Command Line and Profiles")
        .alert(tr("Configuration Profile"), isPresented: Binding(get: { report != nil }, set: { if !$0 { report = nil } })) {
            Button(tr("OK")) { report = nil }
        } message: {
            Text(report ?? "")
        }
    }

    private func exportProfile() {
        guard let url = SettingsFilePanels.saveLocation(title: tr("Export Configuration Profile"), name: "eNGF Policy.mobileconfig") else { return }
        do {
            try model.managementPolicy.profile().write(to: url, options: .atomic)
        } catch {
            report = error.localizedDescription
        }
    }

    private func installProfile() {
        guard let url = SettingsFilePanels.chooseFile(title: tr("Install a Configuration Profile")) else { return }
        do {
            let read = try ManagementPolicy.read(Data(contentsOf: url))
            Task {
                let done = await model.applyPolicy(read.policy)
                let skipped = read.ignored.isEmpty ? [] : [tr("Ignored: \(read.ignored.joined(separator: ", "))")]
                let lines = done.map { shown($0) } + skipped
                report = lines.isEmpty ? tr("Nothing to change") : lines.joined(separator: "\n")
            }
        } catch {
            report = tr("This file is not an eNGF configuration profile.")
        }
    }
}
