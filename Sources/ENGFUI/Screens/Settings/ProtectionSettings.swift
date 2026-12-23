import SwiftUI
import ENGFCore

struct ProtectionSettings: View {
    @Environment(AppModel.self) private var model

    static func durationTitle(_ seconds: Int) -> String {
        switch seconds {
        case ..<60: "\(seconds) seconds"
        case 60: "1 minute"
        default: "\(seconds / 60) minutes"
        }
    }

    var body: some View {
        Form {
            FilteringSection()
            Section {
                Toggle("Switch profiles automatically", isOn: model.setting(\.switchProfilesAutomatically))
                    .infoHelp("Switch the active profile by itself when a network or a schedule matches one.", more: "eNGF changes the active profile when the current network or the time of day matches one of your profiles. With this off, the profile changes only when you change it.")
                Toggle("Ask when joining an unknown network", isOn: model.setting(\.askOnUnknownNetwork))
                    .disabled(!model.settings.switchProfilesAutomatically)
                    .infoHelp("Ask which profile to use when this Mac joins a network no profile recognizes. Needs automatic profile switching.", more: "When this Mac joins a network that no profile recognizes, eNGF asks which profile to use. Available only while automatic profile switching is on.")
                Picker("Profile during calls", selection: model.setting(\.callProfileID)) {
                    Text("No change").tag(UUID?.none)
                    ForEach(model.profiles.filter { model.isHere($0.machineID) }) { Text($0.name).tag(UUID?.some($0.id)) }
                }
                    .infoHelp("The profile to use while a microphone is in use, such as during a call. No change leaves the profile as it is. Stays with this Mac.", more: "While a microphone is in use, such as during a call, eNGF switches to the profile you pick here. No change leaves the profile as it is. This choice stays with this Mac and lists only profiles of this Mac.")
            } header: {
                Text("Profiles")
            }
            .settingsAnchor("Profiles")
            Section {
                Toggle("Block connections outside a VPN", isOn: model.setting(\.vpnKillSwitch))
                    .infoHelp("Nothing leaves the Mac outside a VPN, apart from the local network and rules allowed without one. Off by default.", more: "A kill switch for VPN use: connections that would leave the Mac outside a VPN are blocked. The local network and rules that are allowed without a VPN are exempt. Off by default.")
                ExitLookupRows()
            } header: {
                Text("VPN")
            }
            .settingsAnchor("VPN")
            Section {
                Toggle("Undo risky changes unless kept", isOn: model.setting(\.revertRiskyChanges))
                    .infoHelp("Silent Deny, a Deny rule for every connection, blocking outside a VPN and a route that blocks when its interface is gone are put back unless you choose Keep Changes in time. On by default.", more: "A change that can cut this Mac off, for example while you work over Screen Sharing or SSH, or when a broad Deny rule stops DNS, is applied at once and put back by itself unless you choose Keep Changes before the time runs out. The filter extension keeps its own timer, so the change is put back even if eNGF hangs or is closed. Only the earlier, less restrictive setting comes back. Keeping and putting back both work while Settings are locked. Lockdown is never put back: it is the panic switch. Stays with this Mac.")
                Picker("Time to keep a change", selection: model.setting(\.revertSeconds)) {
                    ForEach(RevertWindow.choices, id: \.self) { Text(Self.durationTitle($0)).tag($0) }
                }
                    .disabled(!model.settings.revertRiskyChanges)
                    .infoHelp("How long you have to choose Keep Changes before a risky change is put back.", more: "How long a risky change waits for Keep Changes. When the time runs out, eNGF and its filter extension put back the earlier setting and record it in the audit log.")
            } header: {
                Text("Risky Changes")
            }
            .settingsAnchor("Risky Changes")
            if !model.trackerCatalog.isEmpty { TrackersSection() }
            Section("Incoming Connections") {
                Toggle("Allow incoming connections from the local network", isOn: model.setting(\.allowIncomingFromLocalNetwork))
                    .infoHelp("Allow incoming connections from the local network that no rule decides. A profile can decide this differently.", more: "Lets other devices on the local network connect to this Mac when no rule decides the connection. A profile can set this differently from the global choice here.")
            }
            .settingsAnchor("Incoming Connections")
            Section("Local Network") { LocalRangesField() }
            .settingsAnchor("Local Network")
            ProtectionHealthSection()
            AttackPatternSection()
            ConnectionRateSection()
            TripwireSection()
            CaptureAccessSection()
            FileProtectionSection()
            SystemNoticesSection()
            ProcessTreeSection()
            SecretAccessSection()
            LaunchControlSection()
            LaunchAskSection()
            FileEncryptionSection()
            RoutingSection()
            InspectionSection()
            DNSProtectionSection()
            if model.systemDNS != nil { EncryptedDNSSection() }
        }
        .formStyle(.grouped)
    }
}

private struct FilteringSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section("Filtering") {
            if model.managesMode || model.managedEnforces { ManagedNotice() }
            Picker("When no rule matches", selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .window) })) {
                ForEach(OperatingMode.allCases) { mode in Text(mode.title).tag(mode) }
            }
            .disabled(model.managesMode)
            .infoHelp("What happens to a connection no rule decides: ask you (Alert), allow it (Silent Allow) or deny it (Silent Deny). Rules always apply first.", more: "The operating mode: Alert asks you about each unknown connection, Silent Allow lets it through, and Silent Deny blocks it. Rules always apply first, so this only covers connections that no rule decides.")
            Toggle("Filter connections", isOn: Binding(get: { model.filterEnabled || model.managedEnforces },
                                                         set: { model.setFilterEnabled($0, by: .window) }))
                .disabled(model.managedEnforces)
                .infoHelp("Turn the network filter on or off. Off, every connection is allowed without checking rules. Blocking needs eNGF in the Applications folder and its filter extension approved in System Settings.", more: "Switches the network filter. With it off, every connection is allowed without checking the rules. Blocking and alerts need eNGF in the Applications folder and its filter extension approved in System Settings; otherwise eNGF can only monitor.")
            Toggle(isOn: Binding(get: { model.lockdown }, set: { model.setLockdown($0, by: .window) })) {
                Text("Lockdown").foregroundStyle(model.lockdown ? Theme.denied : .primary)
            }
            .infoHelp("Cut every connection except those of Allow rules and the local network.", more: "Lockdown blocks every connection except those that an Allow rule covers and the local network. Use it when you want nothing unexpected to leave the Mac. Turn it off to return to the normal mode.")
            Toggle("Lockdown automatically on critical findings", isOn: model.setting(\.autoLockdownOnCritical))
                .infoHelp("Turn Lockdown on by itself when a new critical security finding appears. Off by default.", more: "When a new critical security finding appears, eNGF turns Lockdown on by itself. You turn it off again by hand. Off by default.")
            PauseRow()
                .disabled(model.managedEnforces)
            Toggle("Read server names from TLS", isOn: model.setting(\.readServerNames))
                .infoHelp("Read the server name from the TLS handshake of outgoing connections to port 443 that have no other name. Needs the filter extension, not available in monitoring only mode. Off by default.", more: "For outgoing connections to port 443 that have no other name, eNGF reads the server name from the start of the TLS handshake, so rules and logs can show a name and not only an address. Nothing is decrypted. It needs the filter extension and is not available in monitoring only mode. Off by default.")
            Picker("Rules that include helpers allow", selection: model.setting(\.helpersAnyProgram)) {
                Text("The same developer").tag(false)
                Text("Everything it starts").tag(true)
            }
                .infoHelp("Whether a rule that includes helpers allows the helpers signed by the same developer, or any program the application starts. The second opens more.", more: "Decides what a rule with Include helpers covers. The same developer covers helper programs signed by the same developer as the application. Everything it starts covers any program the application launches, which opens more than the first.")
        }
        .settingsAnchor("Filtering")
    }
}

private struct PauseRow: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let pause = model.pause {
            LabeledContent {
                PauseControl(origin: .window)
            } label: {
                Text("Protection is paused")
                PauseTimeLeft(pause: pause)
            }
            .help("Every connection is allowed while protection is paused. Resume ends the pause at once.")
        } else {
            LabeledContent("Pause protection") { PauseControl(origin: .window) }
                .help("Allow every connection for a while. Needs the network filter to be on, and is unavailable while the settings are locked.")
        }
    }
}

private struct TrackersSection: View {
    @Environment(AppModel.self) private var model

    private var blocking: Binding<Bool> {
        Binding(get: { model.isTrackerListBlocking },
                set: { on in if on || model.permitsChange(by: .window) { model.setTrackerListEnabled(on) } })
    }

    var body: some View {
        Section {
            Toggle("Block known trackers", isOn: blocking)
                .infoHelp("Block the known trackers list derived from Exodus Privacy. It is added to the active profile.", more: "Blocks a list of known trackers that ships inside eNGF, derived from Exodus Privacy. The list is added to the active profile.")
        } header: {
            Text("Trackers")
        } footer: {
            Text("Tracker data from Exodus Privacy (ODbL).").font(.caption)
        }
        .settingsAnchor("Trackers")
    }
}

private struct ExitLookupRows: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.exitCountry {
            Picker("Exit address lookup", selection: model.setting(\.exitLookupSource)) {
                ForEach(ExitLookupSource.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp("Where eNGF asks for the public address your traffic leaves from, only while a rule allows an app only through chosen countries. OpenDNS answers one DNS question; or use an HTTPS address of your own.", more: "Rules can allow an application only while the Mac leaves the internet through chosen countries. For that eNGF learns the public exit address, only while an enabled rule uses the condition, and finds its country in the local country database. OpenDNS (default) answers one DNS question for myip.opendns.com sent from the Mac, bound to the interface a rule names, so a VPN is asked on its own path. With an HTTPS address, eNGF requests that address over the default route and reads the address from the plain text answer. Nothing else is sent. It is looked up again when the network or a VPN changes and every 10 minutes.")
            .onChange(of: model.settings.exitLookupSource) { model.restartExitLookup() }
            if model.settings.exitLookupSource == .https {
                TextField("HTTPS address", text: model.setting(\.exitLookupURL), prompt: Text("https://"))
                    .onSubmit { model.restartExitLookup() }
                    .infoHelp("An https address that answers with the caller's public address as plain text, for example the one of a service you run.", more: "The answer must be the address alone, or a line ip=address. Anything else counts as no answer, and rules then use their choice for an unknown exit country.")
            }
            LabeledContent("Exit country now") {
                Text(model.exitStatusText)
                    .help(model.exitReading.map { "Exit address \($0.address)" } ?? "No exit address known")
            }
        }
    }
}
