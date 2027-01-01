import SwiftUI
import ENGFCore

struct ProtectionSettings: View {
    @Environment(AppModel.self) private var model

    static func durationTitle(_ seconds: Int) -> String {
        switch seconds {
        case ..<60: tr("\(seconds) seconds")
        default: tr("\(seconds / 60) minutes")
        }
    }

    var body: some View {
        Form {
            FilteringSection()
            Section {
                Toggle(tr("Switch profiles automatically"), isOn: model.setting(\.switchProfilesAutomatically))
                    .infoHelp(tr("Switch the active profile by itself when a network or a schedule matches one."), more: tr("eNGF changes the active profile when the current network or the time of day matches one of your profiles. With this off, the profile changes only when you change it."))
                Toggle(tr("Ask when joining an unknown network"), isOn: model.setting(\.askOnUnknownNetwork))
                    .disabled(!model.settings.switchProfilesAutomatically)
                    .infoHelp(tr("Ask which profile to use when this Mac joins a network no profile recognizes. Needs automatic profile switching."), more: tr("When this Mac joins a network that no profile recognizes, eNGF asks which profile to use. Available only while automatic profile switching is on."))
                Picker(tr("Profile during calls"), selection: model.setting(\.callProfileID)) {
                    Text(tr("No change")).tag(UUID?.none)
                    ForEach(model.profiles.filter { model.isHere($0.machineID) }) { Text($0.title).tag(UUID?.some($0.id)) }
                }
                    .infoHelp(tr("The profile to use while a microphone is in use, such as during a call. No change leaves the profile as it is. Stays with this Mac."), more: tr("While a microphone is in use, such as during a call, eNGF switches to the profile you pick here. No change leaves the profile as it is. This choice stays with this Mac and lists only profiles of this Mac."))
            } header: {
                Text(tr("Profiles"))
            }
            .settingsAnchor("Profiles")
            Section {
                Toggle(tr("Block connections outside a VPN"), isOn: model.setting(\.vpnKillSwitch))
                    .infoHelp(tr("Nothing leaves the Mac outside a VPN, apart from the local network and rules allowed without one. Off by default."), more: tr("A kill switch for VPN use: connections that would leave the Mac outside a VPN are blocked. The local network and rules that are allowed without a VPN are exempt. Off by default."))
                ExitLookupRows()
            } header: {
                Text(tr("VPN"))
            }
            .settingsAnchor("VPN")
            Section {
                Toggle(tr("Undo risky changes unless kept"), isOn: model.setting(\.revertRiskyChanges))
                    .infoHelp(tr("Silent Deny, a Deny rule for every connection, blocking outside a VPN and a route that blocks when its interface is gone are put back unless you choose Keep Changes in time. On by default."), more: tr("A change that can cut this Mac off, for example while you work over Screen Sharing or SSH, or when a broad Deny rule stops DNS, is applied at once and put back by itself unless you choose Keep Changes before the time runs out. The filter extension keeps its own timer, so the change is put back even if eNGF hangs or is closed. Only the earlier, less restrictive setting comes back. Keeping and putting back both work while Settings are locked. Lockdown is never put back: it is the panic switch. Stays with this Mac."))
                Picker(tr("Time to keep a change"), selection: model.setting(\.revertSeconds)) {
                    ForEach(RevertWindow.choices, id: \.self) { Text(Self.durationTitle($0)).tag($0) }
                }
                    .disabled(!model.settings.revertRiskyChanges)
                    .infoHelp(tr("How long you have to choose Keep Changes before a risky change is put back."), more: tr("How long a risky change waits for Keep Changes. When the time runs out, eNGF and its filter extension put back the earlier setting and record it in the audit log."))
            } header: {
                Text(tr("Risky Changes"))
            }
            .settingsAnchor("Risky Changes")
            if !model.trackerCatalog.isEmpty { TrackersSection() }
            Section(tr("Incoming Connections")) {
                Toggle(tr("Allow incoming connections from the local network"), isOn: model.setting(\.allowIncomingFromLocalNetwork))
                    .infoHelp(tr("Allow incoming connections from the local network that no rule decides. A profile can decide this differently."), more: tr("Lets other devices on the local network connect to this Mac when no rule decides the connection. A profile can set this differently from the global choice here."))
            }
            .settingsAnchor("Incoming Connections")
            Section(tr("Local Network")) { LocalRangesField() }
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
        Section(tr("Filtering")) {
            if model.managesMode || model.managedEnforces { ManagedNotice() }
            Picker(tr("When no rule matches"), selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .window) })) {
                ForEach(OperatingMode.allCases) { mode in Text(mode.title).tag(mode) }
            }
            .disabled(model.managesMode)
            .infoHelp(tr("What happens to a connection no rule decides: ask you (Alert), allow it (Silent Allow) or deny it (Silent Deny). Rules always apply first."), more: tr("The operating mode: Alert asks you about each unknown connection, Silent Allow lets it through, and Silent Deny blocks it. Rules always apply first, so this only covers connections that no rule decides."))
            Toggle(tr("Filter connections"), isOn: Binding(get: { model.filterEnabled || model.managedEnforces },
                                                         set: { model.setFilterEnabled($0, by: .window) }))
                .disabled(model.managedEnforces)
                .infoHelp(tr("Turn the network filter on or off. Off, every connection is allowed without checking rules. Blocking needs eNGF in the Applications folder and its filter extension approved in System Settings."), more: tr("Switches the network filter. With it off, every connection is allowed without checking the rules. Blocking and alerts need eNGF in the Applications folder and its filter extension approved in System Settings; otherwise eNGF can only monitor."))
            Toggle(isOn: Binding(get: { model.lockdown }, set: { model.setLockdown($0, by: .window) })) {
                Text(tr("Lockdown")).foregroundStyle(model.lockdown ? Theme.denied : .primary)
            }
            .infoHelp(tr("Cut every connection except those of Allow rules and the local network."), more: tr("Lockdown blocks every connection except those that an Allow rule covers and the local network. Use it when you want nothing unexpected to leave the Mac. Turn it off to return to the normal mode."))
            Toggle(tr("Lockdown automatically on critical findings"), isOn: model.setting(\.autoLockdownOnCritical))
                .infoHelp(tr("Turn Lockdown on by itself when a new critical security finding appears. Off by default."), more: tr("When a new critical security finding appears, eNGF turns Lockdown on by itself. You turn it off again by hand. Off by default."))
            PauseRow()
                .disabled(model.managedEnforces)
            Toggle(tr("Block unknown connections while eNGF is closed"), isOn: model.setting(\.blocksWhenClosed))
                .infoHelp(tr("While eNGF is closed, block the connections it would ask you about instead of allowing them. Needs the filter extension, not available in monitoring only mode. Off by default."), more: tr("In Alert mode eNGF asks about connections no rule decides. While it is closed, also after a crash or a restart, nobody can answer, and they are allowed. With this on they are blocked until eNGF opens again, so every program without a rule loses the network. Rules keep applying, and address setup, name lookups by macOS and eNGF itself stay allowed. If the Mac needs a VPN or the network to log in, make Allow rules for that first. It needs the filter extension and is not available in monitoring only mode. Off by default."))
            if model.settings.blocksWhenClosed, model.wouldBlockAppleServices {
                Label(tr("No rule allows Apple’s services, so macOS loses its connections too while eNGF is closed"),
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.attention)
            }
            Toggle(tr("Read server names from TLS"), isOn: model.setting(\.readServerNames))
                .infoHelp(tr("Read the server name from the TLS handshake of outgoing connections to port 443 that have no other name. Needs the filter extension, not available in monitoring only mode. Off by default."), more: tr("For outgoing connections to port 443 that have no other name, eNGF reads the server name from the start of the TLS handshake, so rules and logs can show a name and not only an address. Nothing is decrypted. It needs the filter extension and is not available in monitoring only mode. Off by default."))
            Toggle(tr("Blocklists follow DNS aliases"), isOn: model.setting(\.blocklistsFollowAliases))
                .infoHelp(tr("Also block a server whose name is only an alias of a name on one of your blocklists. Needs the filter extension, not available in monitoring only mode. Off by default."), more: tr("Some sites give a tracker a name of their own, such as metrics.shop.example, that is an alias (CNAME) of the tracker’s name in DNS. With this on, eNGF reads the aliases in DNS answers, and a blocklist that names the tracker blocks the alias too. Rules never look at aliases, and an Allow rule for either host name makes an exception. A site that needs the server may stop working. Not seen: DNS over HTTPS inside a browser, and names looked up before you turned this on. It needs the filter extension and is not available in monitoring only mode. Off by default."))
            Toggle(tr("“Every country except” rules also stop unknown countries"), isOn: model.setting(\.countsUnknownCountries))
                .infoHelp(tr("Deny and Ask rules for every country except some also cover addresses whose country eNGF does not know. Off by default."), more: tr("A rule for every country except some, such as Deny every country except Poland, normally passes over an address whose country is not in the database. With this on, a Deny or Ask rule of that kind covers it too. Allow rules, rules for chosen countries and the local network are not affected. If the country database is missing, every server on the internet counts as unknown, so such a Deny rule blocks them all. Off by default."))
            Picker(tr("Rules that include helpers allow"), selection: model.setting(\.helpersAnyProgram)) {
                Text(tr("The same developer")).tag(false)
                Text(tr("Everything it starts")).tag(true)
            }
                .infoHelp(tr("Whether a rule that includes helpers allows the helpers signed by the same developer, or any program the application starts. The second opens more."), more: tr("Decides what a rule with Include helpers covers. The same developer covers helper programs signed by the same developer as the application. Everything it starts covers any program the application launches, which opens more than the first."))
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
                Text(tr("Protection is paused"))
                PauseTimeLeft(pause: pause)
            }
            .help(tr("Every connection is allowed while protection is paused. Resume ends the pause at once."))
        } else {
            LabeledContent(tr("Pause protection")) { PauseControl(origin: .window) }
                .help(tr("Allow every connection for a while. Needs the network filter to be on, and is unavailable while the settings are locked."))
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
            Toggle(tr("Block known trackers"), isOn: blocking)
                .infoHelp(tr("Block the known trackers list derived from Exodus Privacy. It is added to the active profile."), more: tr("Blocks a list of known trackers that ships inside eNGF, derived from Exodus Privacy. The list is added to the active profile."))
        } header: {
            Text(tr("Trackers"))
        } footer: {
            Text(tr("Tracker data from Exodus Privacy (ODbL).")).font(.caption)
        }
        .settingsAnchor("Trackers")
    }
}

private struct ExitLookupRows: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.exitCountry {
            Picker(tr("Exit address lookup"), selection: model.setting(\.exitLookupSource)) {
                ForEach(ExitLookupSource.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp(tr("Where eNGF asks for the public address your traffic leaves from, only while a rule allows an app only through chosen countries. OpenDNS answers one DNS question; or use an HTTPS address of your own."), more: tr("Rules can allow an application only while the Mac leaves the internet through chosen countries. For that eNGF learns the public exit address, only while an enabled rule uses the condition, and finds its country in the local country database. OpenDNS (default) answers one DNS question for myip.opendns.com sent from the Mac, bound to the interface a rule names, so a VPN is asked on its own path. With an HTTPS address, eNGF requests that address over the default route and reads the address from the plain text answer. Nothing else is sent. It is looked up again when the network or a VPN changes and every 10 minutes."))
            .onChange(of: model.settings.exitLookupSource) { model.restartExitLookup() }
            if model.settings.exitLookupSource == .https {
                TextField(tr("HTTPS address"), text: model.setting(\.exitLookupURL), prompt: Text(tr("https://")))
                    .onSubmit { model.restartExitLookup() }
                    .infoHelp(tr("An https address that answers with the caller's public address as plain text, for example the one of a service you run."), more: tr("The answer must be the address alone, or a line ip=address. Anything else counts as no answer, and rules then use their choice for an unknown exit country."))
            }
            LabeledContent(tr("Exit country now")) {
                Text(model.exitStatusText)
                    .help(model.exitReading.map { tr("Exit address \($0.address)") } ?? tr("No exit address known"))
            }
        }
    }
}
