import SwiftUI
import ENGFCore

struct FileProtectionSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section(tr("eNGF's Files")) {
                Toggle(tr("Protect eNGF's files"), isOn: isOn)
                    .infoHelp(tr("Watch for programs that change the files with eNGF's rules and settings, or the app. Uses eNGF's Endpoint Security extension."), more: tr("Your rules and settings are in your Library folder, where any program you run can write. eNGF's Endpoint Security extension sees every attempt to write, rename, delete, link or replace these files, the extensions' folders and eNGF.app, and lets only eNGF, its updater and macOS itself change them. Reading stays allowed, so backups work. Dragging eNGF.app in the Finder stays allowed. Turn this off before you restore the files from a backup by hand. It does not stop an administrator. macOS asks you to allow the extension, and the extension needs Full Disk Access."))
                if model.settings.fileProtectionMode != .off {
                    Picker(tr("Programs that change them"), selection: model.setting(\.fileProtectionMode)) {
                        ForEach([CaptureAccessMode.monitor, .enforce]) { Text($0.title).tag($0) }
                    }
                    .infoHelp(tr("Monitor Only lets the change through and raises a finding. Enforce denies it."), more: tr("Start with Monitor Only and look at the findings for a few days: a backup, cleaning or package manager program you use may be among them. Then switch to Enforce. Going back asks for an administrator password."))
                    EndpointStatusRows(capability: \.protection)
                }
            }
            .settingsAnchor("eNGF's Files")
        }
    }

    private var isOn: Binding<Bool> {
        Binding(get: { model.settings.fileProtectionMode != .off },
                set: { on in model.updateSettingsFromWindow { $0.fileProtectionMode = on ? .monitor : .off } })
    }
}

struct SystemNoticesSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section(tr("System Notices")) {
                Toggle(tr("Report launch items, remote logins and malware"), isOn: model.setting(\.systemNoticesEnabled))
                    .infoHelp(tr("Raise findings from what macOS reports, next to the program's connections. Uses eNGF's Endpoint Security extension; nothing is blocked."), more: tr("macOS tells eNGF's Endpoint Security extension when a program is set to start by itself, someone logs in through Remote Login or Screen Sharing, XProtect finds malware, Gatekeeper is overridden, a running program's signature stops being valid, a program gets Full Disk Access, Accessibility, Screen Recording or Input Monitoring, or a configuration profile is installed. Each becomes a finding that joins the program's connections in Incidents. Findings of one kind can be turned off under Detections. Nothing can be blocked or slowed by this. macOS asks you to allow the extension, and the extension needs Full Disk Access."))
                if model.settings.systemNoticesEnabled { EndpointStatusRows(capability: \.notices) }
                Toggle(tr("Report changes to shell startup files, cron tables and login hooks"), isOn: model.setting(\.autostartWatchEnabled))
                    .infoHelp(tr("Raise a finding when a program changes a file from which something starts by itself outside Login Items, and name the program. Uses eNGF's Endpoint Security extension; nothing is blocked."), more: tr("Malware that wants to come back after a restart can add a line to .zshrc, .zprofile, .bash_profile or .profile of a user, or to the same files for the whole Mac, add a cron table, or set the login or logout hook of macOS. None of these appear in Login Items. eNGF's Endpoint Security extension is told when exactly these files change and names the program that did it and the program that started it. It never reads the shell files or cron tables; of the login window preferences it only compares whether a hook changed. Changes by macOS's own installer are not reported. macOS asks you to allow the extension, and the extension needs Full Disk Access."))
                if model.settings.autostartWatchEnabled { EndpointStatusRows(capability: \.autostart) }
                Toggle(tr("Report suspicious uses of macOS tools"), isOn: model.setting(\.tellingLaunchesEnabled))
                    .infoHelp(tr("Raise a finding when a program asks for your password in a window of its own, tries it, turns Gatekeeper off or turns Remote Login on with macOS's tools. Uses eNGF's Endpoint Security extension; nothing is blocked."), more: tr("macOS tells eNGF's Endpoint Security extension when osascript, spctl, systemsetup or dscl starts. It looks at the arguments for these four uses, keeps and passes on nothing of them, and names the program that started the tool. Installers and management tools do this honestly at times, and a program can avoid it, so take a finding as a hint."))
                if model.settings.tellingLaunchesEnabled { EndpointStatusRows(capability: \.telling) }
            }
            .settingsAnchor("System Notices")
        }
    }
}

struct ProcessTreeSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section(tr("Process Tree")) {
                Toggle(tr("Follow which program started which"), isOn: model.setting(\.processTreeEnabled))
                    .infoHelp(tr("Alerts and rules also know programs that ended before the connection was made. Uses eNGF's Endpoint Security extension; nothing is blocked."), more: tr("A rule with \"Started by\" and \"Also through other programs\" follows the programs above the one that connects. macOS forgets them once they end, so a script that starts a tool in the background and ends would leave the tool without a past. With this on, eNGF's Endpoint Security extension notes every start and end of a program and keeps the chain in memory while the program runs. Alerts and the monitor then show the whole chain. Only the programs are noted, never their arguments. macOS asks you to allow the extension, and the extension needs Full Disk Access."))
                if model.settings.processTreeEnabled { EndpointStatusRows(capability: \.processes) }
            }
            .settingsAnchor("Process Tree")
        }
    }
}

struct SecretAccessSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section(tr("Passwords and Keys")) {
                Toggle(tr("Watch files with passwords and keys"), isOn: isOn)
                    .infoHelp(tr("Watch for programs that read the passwords, cookies and keys another program keeps in files. Uses eNGF's Endpoint Security extension."), more: tr("Malware that steals accounts copies the files in which browsers keep passwords and cookies, messengers their session, and tools their keys. eNGF's Endpoint Security extension sees every attempt to read, copy, link or move them: Chrome, Edge, Brave, Vivaldi, Arc, Opera, Firefox, Signal, Discord, Slack, Telegram Desktop, SSH keys, and keys for AWS, Google Cloud, Azure, Kubernetes, GitHub and Git. The program a file belongs to, macOS itself and the programs you allow may read it. Keys for cloud services belong to no single program, so allow the tools you use. Safari is left out because macOS protects its files. eNGF does not read the files. macOS asks you to allow the extension, and the extension needs Full Disk Access."))
                if model.settings.secretAccessMode != .off {
                    Picker(tr("Programs that read them"), selection: model.setting(\.secretAccessMode)) {
                        ForEach([CaptureAccessMode.monitor, .enforce]) { Text($0.title).tag($0) }
                    }
                    .infoHelp(tr("Monitor Only lets the program read and raises a finding. Enforce denies it."), more: tr("Start with Monitor Only, read the findings for a few days and allow the programs you use: a backup, a password manager, command line tools. Then switch to Enforce. The Finder is not allowed by itself, because a script can make it copy files. Going back asks for an administrator password."))
                    Toggle(tr("Ask before a program that read them connects"), isOn: model.setting(\.asksAfterSecretRead))
                        .infoHelp(tr("For ten minutes after the read, each new server is asked about, even when a rule allows it."), more: tr("Covers the program that read the file, everything it starts, and the script it ran in. Programs you allowed below are not asked about. Turning this off asks for an administrator password."))
                    EndpointStatusRows(capability: \.secrets)
                    CaptureAccessPrograms(list: .secrets, processes: model.secretReaders)
                    Toggle(tr("Also watch .env files with keys"), isOn: watchesEnvFiles)
                        .infoHelp(tr("Watch for programs that read an .env file of your projects, when it holds an API key or a private key."), more: tr("eNGF looks for files named .env, .env.local and the like in the folders of your home and watches those that hold an API key or a private key. It remembers whose key it is, never the key. Passwords are not recognized. Hidden folders, your Library folder and other volumes are not searched."))
                    if model.settings.envFileMode != .off {
                        Picker(tr("Programs that read .env files"), selection: model.setting(\.envFileMode)) {
                            ForEach([CaptureAccessMode.monitor, .enforce]) { Text($0.title).tag($0) }
                        }
                        .infoHelp(tr("Monitor Only lets the program read and raises a finding. Enforce denies it."), more: tr("Allow holds for all .env files only for a signed app, such as an editor, with the extensions it runs. For any other program, such as node, python or cat, it holds in the project shown, and a harmful package in that project can then still read its file. Enforce also keeps programs you did not allow, the Finder included, from moving or copying a folder with such a file. Start with Monitor Only. Going back asks for an administrator password."))
                        EndpointStatusRows(capability: \.envFiles)
                        if model.endpointCapabilities.missesEnvFiles == true {
                            LabeledContent(tr("Files with keys")) { Text(tr("Not all are watched")).foregroundStyle(Theme.attention) }
                        }
                        CaptureAccessPrograms(list: .envFiles, processes: [], readers: model.envFileReaders)
                    }
                }
            }
            .settingsAnchor("Passwords and Keys")
        }
    }

    private var isOn: Binding<Bool> {
        Binding(get: { model.settings.secretAccessMode != .off },
                set: { on in model.updateSettingsFromWindow { $0.secretAccessMode = on ? .monitor : .off } })
    }

    private var watchesEnvFiles: Binding<Bool> {
        Binding(get: { model.settings.envFileMode != .off },
                set: { on in model.updateSettingsFromWindow { $0.envFileMode = on ? .monitor : .off } })
    }
}

struct LaunchControlSection: View {
    @Environment(AppModel.self) private var model
    @State private var refusal: String?

    var body: some View {
        if model.features.captureAccess {
            Section(tr("Programs That May Not Open")) {
                Toggle(tr("Stop the programs you choose from opening"), isOn: model.setting(\.launchBlockingEnabled))
                    .infoHelp(tr("Programs you add here do not start, wherever they are started from. Uses eNGF's Endpoint Security extension."), more: tr("Name a program by its code hash (this very build), its signing identifier (every version of it from the same developer) or its team (everything that developer signs). The most specific rule decides, so Open Anyway for one program of a team overrides Do Not Open for the team. Programs that are part of macOS and eNGF itself always open. The extension decides from the list in memory at each launch and never waits: if it cannot answer in time, the program opens. Removing a rule, adding an exception and turning this off ask for an administrator password. macOS asks you to allow the extension, and the extension needs Full Disk Access."))
                if model.settings.launchBlockingEnabled {
                    EndpointStatusRows(capability: \.launches)
                    ForEach(model.settings.launchRules) { rule in
                        LabeledContent(rule.name) {
                            Text(Self.effect(rule))
                                .foregroundStyle(rule.allow ? Theme.allowed : Theme.denied)
                            Button(tr("Remove")) { model.removeLaunchRule(rule.id) }
                        }
                        .help(rule.teamID.map { "\(rule.value) (\($0))" } ?? rule.value)
                    }
                    Menu(tr("Add Program")) {
                        choices(allow: false)
                        Divider()
                        choices(allow: true)
                    }
                    .fixedSize()
                }
            }
            .settingsAnchor("Programs That May Not Open")
            .alert(tr("No rule was added"), isPresented: Binding(get: { refusal != nil }, set: { if !$0 { refusal = nil } })) {
                Button(tr("OK")) { refusal = nil }
            } message: {
                Text(refusal ?? "")
            }
        }
    }

    private static func effect(_ rule: LaunchRule) -> String {
        switch (rule.kind, rule.allow) {
        case (.codeHash, true): tr("Opens, by code hash")
        case (.codeHash, false): tr("Does not open, by code hash")
        case (.signingID, true): tr("Opens, by signing identifier")
        case (.signingID, false): tr("Does not open, by signing identifier")
        case (.team, true): tr("Opens, by team")
        case (.team, false): tr("Does not open, by team")
        }
    }

    private static func choiceTitle(_ kind: LaunchRule.Kind, allow: Bool) -> String {
        switch (kind, allow) {
        case (.codeHash, true): tr("Open Anyway by Code Hash…")
        case (.codeHash, false): tr("Do Not Open by Code Hash…")
        case (.signingID, true): tr("Open Anyway by Signing Identifier…")
        case (.signingID, false): tr("Do Not Open by Signing Identifier…")
        case (.team, true): tr("Open Anyway by Team…")
        case (.team, false): tr("Do Not Open by Team…")
        }
    }

    @ViewBuilder private func choices(allow: Bool) -> some View {
        ForEach(LaunchRule.Kind.allCases, id: \.self) { kind in
            Button(Self.choiceTitle(kind, allow: allow)) { add(kind, allow: allow) }
        }
    }

    private func add(_ kind: LaunchRule.Kind, allow: Bool) {
        guard model.inputGuard.allowsAction else {
            refusal = tr("Remote and synthetic clicks are ignored. Choose again with this Mac's own mouse or keyboard.")
            return
        }
        AppCatalog.chooseFile { app in
            guard let path = app.path else { return }
            refusal = model.addLaunchRule(forProgramAt: path, kind: kind, allow: allow)
        }
    }
}

struct LaunchAskSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section(tr("Downloaded Programs")) {
                Toggle(tr("Ask before downloaded programs and scripts open"), isOn: model.setting(\.launchAskEnabled))
                    .infoHelp(tr("A downloaded program that is not notarized, or a downloaded script, is stopped the first time it starts, and eNGF asks you. Uses eNGF's Endpoint Security extension."), more: tr("Downloaded means the file still carries the mark macOS gives downloads. A program signed by a developer known to Apple is not asked about, since it can be notarized; programs that are part of macOS and eNGF never are. Choose Allow to Open in the finding, then start it again: a program is then known by its code hash, a script by its place and contents, so a changed script is asked about again. A file on a network volume, or one eNGF cannot read in time, is asked about without being read, so it may be no download at all. Scripts are recognized when they start by their first line, not when you hand them to an interpreter yourself. While eNGF is not running, such a launch is let through and reported when eNGF opens. Removing an allowed program and turning this off ask for an administrator password."))
                if model.settings.launchAskEnabled {
                    EndpointStatusRows(capability: \.launches)
                    ForEach(model.settings.launchAllowances) { allowance in
                        LabeledContent(allowance.name) {
                            Text(allowance.kind == .program ? tr("Opens, by code hash") : tr("Opens while unchanged"))
                                .foregroundStyle(Theme.allowed)
                            Button(tr("Remove")) { model.removeLaunchAllowance(allowance.id) }
                        }
                        .help(allowance.kind == .program ? allowance.value : "\(allowance.value) (\(allowance.sha256 ?? allowance.stamp ?? ""))")
                    }
                }
            }
            .settingsAnchor("Downloaded Programs")
        }
    }
}

struct FileEncryptionSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section(tr("Files Encrypted Quickly")) {
                Toggle(tr("Watch for programs that encrypt many files"), isOn: isOn)
                    .infoHelp(tr("Notice a program that replaces five of your files with encrypted data within half a minute, as ransomware does. Uses eNGF's Endpoint Security extension."), more: tr("Watched are Desktop, Documents, Downloads, Movies, Music, Pictures, iCloud Drive and other cloud folders of every user. When a program writes, replaces or deletes a file there, the extension reads the first 4 KB of the file to see whether it looks encrypted, and keeps nothing of it. Files changed before the program is noticed stay changed, so this does not replace a backup."))
                if model.settings.encryptionMode != .off {
                    Picker(tr("When one does"), selection: model.setting(\.encryptionMode)) {
                        Text(tr("Report It")).tag(CaptureAccessMode.monitor)
                        Text(tr("Pause It")).tag(CaptureAccessMode.enforce)
                    }
                    .infoHelp(tr("Report It raises a finding. Pause It also stops the program until you decide in Alerts."), more: tr("A paused program does nothing at all, its windows included, until you choose Resume or End Program in the finding. Only programs you run are paused, only while eNGF is open, and those of macOS only when they run scripts. Start with Report It: programs that encrypt files for you, such as an encrypted vault, a backup or a program that syncs such files, can look the same. If critical findings lock the network down, this one does too."))
                    EndpointStatusRows(capability: \.encryption)
                }
                ForEach(model.pausedPrograms) { program in
                    LabeledContent(tr("Paused: \(AppModel.programName(program.process.path))")) {
                        HStack { PausedProgramActions(program: program) }
                    }
                }
                if model.settings.encryptionMode != .off {
                    CaptureAccessPrograms(list: .encryption, processes: [])
                }
            }
            .settingsAnchor("Files Encrypted Quickly")
        }
    }

    private var isOn: Binding<Bool> {
        Binding(get: { model.settings.encryptionMode != .off },
                set: { on in model.updateSettingsFromWindow { $0.encryptionMode = on ? .monitor : .off } })
    }
}

struct PausedProgramActions: View {
    @Environment(AppModel.self) private var model
    let program: EncryptionEvent

    var body: some View {
        Button(tr("Resume"), systemImage: "play.circle") { settle(model.resumeProgram(program)) }
            .help(tr("Let the paused program go on"))
        Button(tr("Always Allow"), systemImage: "checkmark.circle") { settle(model.allowPausedProgram(program)) }
            .help(tr("Never pause this program for this again, whatever scripts or files it works on. macOS asks for an administrator password, then the program goes on."))
        Button(tr("End Program"), systemImage: "xmark.octagon", role: .destructive) { settle(model.endPausedProgram(program)) }
            .help(tr("End the paused program at once, without letting it run again. Its unsaved work is lost."))
    }

    private func settle(_ refusal: String?) {
        if let refusal { model.lastError = ModelError(title: tr("The program is still paused"), message: refusal) }
    }
}

struct EndpointStatusRows: View {
    @Environment(AppModel.self) private var model
    let capability: KeyPath<EndpointCapabilities, EndpointClientState?>

    var body: some View {
        LabeledContent(tr("Status")) { CaptureAccessStatusText(capability: capability) }
        switch model.endpointState(of: capability) {
        case .needsApproval:
            Button(tr("Open Login Items & Extensions")) { model.openSystemSettings(.networkExtensions) }
        case .needsFullDiskAccess:
            Button(tr("Open Full Disk Access")) { model.openSystemSettings(.fullDiskAccess) }
        case .policyRejected:
            Button(tr("Apply Changes")) { model.sendCaptureAccessCommand(.apply) }
        default:
            EmptyView()
        }
    }
}
